//! Detection runtime: file event → score → suspend → isolate → dump → artifacts.
//!
//! The runtime is platform independent. It is generic over the [`ProcessControl`] and
//! [`NetworkIsolator`] implementations, so the same logic that runs on Windows against
//! `NtSuspendProcess` / WFP is executed on Linux against the in-memory mocks
//! (`cargo test -p blackwall-svc`).
//!
//! Responsibilities, in order:
//!
//! 1. **Fast path** — ignore anything that is not a canary event, that has no attributed
//!    PID, that belongs to a protected process (BlackWall itself, kernel, system
//!    binaries) or that the whitelist filter vouches for.
//! 2. **Scoring** — feed [`Signal::CanaryModify`] (+100) into the 10-second sliding
//!    window of [`BehavioralScorer`].
//! 3. **Response** — hand a `Critical` alert to [`DefenderPipeline`], which suspends the
//!    process tree, blocks its outbound traffic and writes `fast_rw_dump.bin`. Nothing
//!    is ever terminated.
//! 4. **Forensics** — write `incident.json` and `key_candidates.json` next to the dump.
//! 5. **User decisions** — [`Runtime::dispatch`] executes what the tray asked for:
//!    `FalsePositiveResume` (resume + lift the WFP block + optionally allowlist),
//!    `Terminate` (only ever from an explicit decision), and host isolate / unisolate.
//!
//! The returned [`EventVerdict`] is what the caller logs and what the CI smoke script
//! greps for, so every decision is observable.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use blackwall_core::canary;
use blackwall_core::exfil::{
    is_external_endpoint, ExfilReadTracker, NoSockets, ReadVerdict, SocketInspector,
};
use blackwall_core::high_entropy::{
    HeaderDestructionGuard, RenameVerdict, WeakSignalGuard, HEADER_MIN_FILE_BYTES,
    HEADER_WINDOW_BYTES,
};
use blackwall_core::ipc::{AlertEvent, FrozenProcess, SignalHit, StatusSnapshot, UserAction};
use blackwall_core::lineage::{is_system_binary, AttackRoot, LineageTable, ProcessKey};
use blackwall_core::pipeline::{DefenderPipeline, ResponseOutcome, FAST_DUMP_FILE};
use blackwall_core::scorer::{BehavioralScorer, ScoreSnapshot, Severity, Signal};
use blackwall_core::traits::{
    FileEvent, IsolationState, NetworkIsolator, OsError, ProcessControl, ProcessGroupId, ProcessId,
    ProcessInfo,
};

use blackwall_intel::{Answer, ScanDepth};

use crate::allowlist::{AllowlistEntry, AllowlistMatch, AllowlistStore};
use crate::artifacts::{self, ArtifactReport};
use crate::exclusions::ExclusionTable;
use crate::intel::IntelService;
use crate::whitelist;

/// What started a critical response, kept so `incident.json` can say *why*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    /// A decoy file was modified (the file is carried for the incident).
    CanaryFile(PathBuf),
    /// A behavioural signal reached the threshold.
    Signal(Signal),
    /// A decoy watchdog process was killed.
    WatchdogKill,
    /// A process-start hash/rule scan matched.
    BinaryScan,
}

impl Trigger {
    /// Stable name written to the incident (`canary_file`, `signal`, ...).
    pub fn name(&self) -> &'static str {
        match self {
            Self::CanaryFile(_) => "canary_file",
            Self::Signal(_) => "signal",
            Self::WatchdogKill => "watchdog_kill",
            Self::BinaryScan => "binary_scan",
        }
    }

    /// The file that started it, when the trigger was a file event.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::CanaryFile(path) => Some(path),
            _ => None,
        }
    }
}

/// Maximum depth used when walking the process tree of a suspect.
pub const MAX_TREE_DEPTH: u8 = 8;
/// PIDs that are never suspended: the idle and system processes.
pub const MIN_PROTECTED_PID: u32 = 4;

/// How long a "this PID was already answered" decision is remembered.
///
/// Windows delivers the buffered directory notifications of a process's open handles after
/// it was suspended or terminated (KH-011), so the decision must outlive the burst — but
/// only the burst. A long uptime with a lot of incidents must never accumulate one map
/// entry per PID forever (hardening wave 6).
pub const HANDLED_TTL_MS: u64 = 10 * 60 * 1_000;
/// Upper bound on remembered PID decisions (also enforced by [`HANDLED_TTL_MS`]).
pub const MAX_HANDLED_PIDS: usize = 4_096;
/// Upper bound on the frozen-process list shown to the tray.
pub const MAX_FROZEN_RECORDS: usize = 512;
/// Upper bound on the alert history kept for the log/UI.
pub const MAX_ALERT_HISTORY: usize = 512;
/// Upper bound on the user-action audit trail.
pub const MAX_ACTION_HISTORY: usize = 256;
/// Upper bound on process entries the scorer tracks at once.
pub const MAX_SCORER_PROCESSES: usize = 4_096;

/// Translates an NT device path (`\Device\HarddiskVolume3\...`, as ETW reports it) into a
/// DOS drive path (`C:\...`). Other paths pass through unchanged; off Windows it is the
/// identity.
pub fn dos_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let text = path.to_string_lossy();
        let stripped = text.strip_prefix(r"\??\").unwrap_or(&text);
        if stripped.to_ascii_lowercase().starts_with(r"\device\") {
            if let Some(converted) = device_to_drive(stripped) {
                return PathBuf::from(converted);
            }
        }
        PathBuf::from(stripped)
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Maps a `\Device\HarddiskVolumeN...` path to its drive letter using `QueryDosDeviceW`
/// (cached once per process).
#[cfg(windows)]
fn device_to_drive(path: &str) -> Option<String> {
    use std::sync::OnceLock;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

    static MAP: OnceLock<Vec<(String, String)>> = OnceLock::new();
    let map = MAP.get_or_init(|| {
        let mut out = Vec::new();
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let wide: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0u16)).collect();
            let mut buffer = [0u16; 1024];
            // SAFETY: `wide` is NUL-terminated and `buffer` outlives the call.
            let len = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buffer)) };
            if len > 0 {
                let device = String::from_utf16_lossy(&buffer[..len as usize]);
                let device = device.trim_end_matches('\0').to_string();
                if !device.is_empty() {
                    out.push((device, drive));
                }
            }
        }
        out
    });
    let lowered = path.to_ascii_lowercase();
    for (device, drive) in map {
        if lowered.starts_with(&device.to_ascii_lowercase()) {
            return Some(format!("{}{}", drive, &path[device.len()..]));
        }
    }
    None
}

/// A filter that can veto a process before the scorer runs (whitelist, signatures, ...).
pub trait FastPathFilter: Send + Sync {
    /// Returns a short reason when `pid`/`image` should be ignored.
    fn skip_reason(&self, pid: ProcessId, image: &Path) -> Option<&'static str>;
}

/// Filter that never skips (tests, environments without signature checking).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoFastPathFilter;

impl FastPathFilter for NoFastPathFilter {
    fn skip_reason(&self, _pid: ProcessId, _image: &Path) -> Option<&'static str> {
        None
    }
}

/// Configuration of the detection runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Quarantine root; every incident gets `<epoch_ms>_<pid>` below it.
    pub quarantine_root: PathBuf,
    /// Per-process dump cap in bytes.
    pub max_dump_bytes: u64,
    /// Extra PIDs that must never be suspended (on top of 0/4 and the service itself).
    pub protected_pids: Vec<u32>,
    /// Upper bound on remembered PID decisions (see [`HANDLED_TTL_MS`]).
    pub max_handled_pids: usize,
    /// Upper bound on the frozen-process list shown to the tray.
    pub max_frozen_records: usize,
    /// Upper bound on the alert history.
    pub max_alerts: usize,
    /// Upper bound on the user-action audit trail.
    pub max_actions: usize,
}

impl RuntimeConfig {
    /// Defaults with an explicit quarantine root.
    pub fn new(quarantine_root: impl Into<PathBuf>) -> Self {
        Self {
            quarantine_root: quarantine_root.into(),
            max_dump_bytes: 128 * 1024 * 1024,
            protected_pids: Vec::new(),
            max_handled_pids: MAX_HANDLED_PIDS,
            max_frozen_records: MAX_FROZEN_RECORDS,
            max_alerts: MAX_ALERT_HISTORY,
            max_actions: MAX_ACTION_HISTORY,
        }
    }
}

/// What the runtime decided about one file event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventVerdict {
    /// Event was not interesting; the reason is stable and loggable.
    Ignored(&'static str),
    /// Score reached the suspicious band; the process is being watched.
    Suspicious {
        /// Process.
        pid: u32,
        /// Accumulated score.
        score: u32,
    },
    /// A signal was recorded below the suspicious band: nothing was evaluated.
    Watched {
        /// Process.
        pid: u32,
        /// Accumulated score.
        score: u32,
    },
    /// The process was already frozen earlier in this session.
    AlreadyFrozen {
        /// Process.
        pid: u32,
    },
    /// Critical score: the response ran.
    Frozen(Box<DetectionOutcome>),
}

/// Result of evaluating one executable against the intelligence layer.
#[derive(Debug, Clone, PartialEq)]
pub enum IntelVerdict {
    /// The process was filtered out before any lookup.
    Ignored(&'static str),
    /// No IOC and no rule matched; the answer carries the cost breakdown.
    Clean(Box<Answer>),
    /// This session already responded to the process (KH-019).
    AlreadyFrozen {
        /// Process.
        pid: u32,
    },
    /// The intelligence match escalated to a critical score and the response ran.
    Frozen(Box<DetectionOutcome>),
}

impl IntelVerdict {
    /// `true` when the process was frozen.
    pub fn is_frozen(&self) -> bool {
        matches!(self, Self::Frozen(_))
    }
}

/// Everything that happened for one critical detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionOutcome {
    /// Alert that triggered the response.
    pub alert: AlertEvent,
    /// Response steps (suspend → isolate → dump).
    pub response: ResponseOutcome,
    /// `incident.json` / `key_candidates.json` when they were written.
    pub artifacts: Option<ArtifactReport>,
    /// Error raised while writing the artifacts, if any (the response itself succeeded).
    pub artifact_error: Option<String>,
    /// Detection → response latency in milliseconds: the whole responder, including the dump.
    ///
    /// Kept because it is what the incident report has always carried, but it is **not** the
    /// TDD's freeze criterion any more — see [`Self::freeze_latency_ms`] (issue #17).
    pub latency_ms: u64,
    /// Detection → freeze latency in milliseconds: the moment `NtSuspendProcess` returned for
    /// every process of the tree.
    ///
    /// This is the TDD's `< 150 ms` (`freeze latency`, `KH-185`). The program that was
    /// encrypting has stopped at this point; the WFP block and the RAM dump come after and do
    /// not delay it.
    pub freeze_latency_ms: u64,
    /// Wall-clock gap from the signal that reached the critical band to the responder's first
    /// instruction, in milliseconds.
    ///
    /// The TDD's window starts when the canary was modified (or the score reached its
    /// threshold), so this is the part of that window the responder cannot see: the fast path,
    /// the scorer and the alert build. Same clock as the caller's `now_ms`, millisecond
    /// resolution.
    pub detect_to_respond_ms: u64,
}

impl DetectionOutcome {
    /// Quarantine directory holding this incident.
    pub fn quarantine_dir(&self) -> Option<&Path> {
        self.response.quarantine_dir.as_deref()
    }
}

/// One process frozen or network-isolated by this session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenRecord {
    /// PID.
    pub pid: u32,
    /// Group the score belongs to.
    pub group_id: u64,
    /// Executable path.
    pub image_path: String,
    /// Score at freeze time.
    pub score: u32,
    /// Freeze time, Unix epoch milliseconds.
    pub frozen_at_ms: u64,
    /// Dump path, when written.
    pub dump_path: Option<PathBuf>,
    /// Quarantine directory, when written.
    pub quarantine_dir: Option<PathBuf>,
    /// `true` when the process is really suspended (`NtSuspendProcess` succeeded).
    ///
    /// `false` means the suspend failed and the WFP network block is the only containment
    /// (issue #35). The record is kept either way so the user sees what was done and can
    /// lift the block with the same `[오탐: 재개]` / `[격리 해제]` action.
    pub suspended: bool,
}

/// What this session already decided about one process.
///
/// Windows delivers the directory notifications buffered for a process's open file
/// handles only when those handles are closed, i.e. usually *after* the process was
/// suspended or terminated (KH-011). Remembering the decision here means such a burst is
/// answered with `AlreadyFrozen` instead of starting a second response against a process
/// that no longer exists (KH-019).
#[derive(Debug, Clone, PartialEq, Eq)]
struct HandledProcess {
    /// Image path resolved at decision time (empty when it could not be read).
    image_path: String,
    /// When the decision was made, so a stale entry can expire instead of suppressing a
    /// later process that reuses the PID.
    recorded_at_ms: u64,
}

/// Result of executing one explicit [`UserAction`].
///
/// `detail` is a compact, greppable trace of what the OS layer reported
/// (`resume:4242:ok; unblock:4242:ok; allowlist:1`), which is exactly what the tray shows
/// and what `scripts/ci-smoke-windows.ps1` asserts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionOutcome {
    /// Action name, see [`UserAction::name`].
    pub action: String,
    /// Target process, for process-scoped actions.
    pub pid: Option<u32>,
    /// `true` when every required OS step succeeded.
    pub accepted: bool,
    /// Greppable trace of the executed steps.
    pub detail: String,
}

impl ActionOutcome {
    /// `true` when the action succeeded.
    pub fn is_accepted(&self) -> bool {
        self.accepted
    }
}

/// Sizes of the runtime's bounded collections, plus what the caps have thrown away.
///
/// A long-running service must keep every one of these flat; the periodic
/// `state_caps` log line shows them so a leak is visible before it costs the user RAM
/// (hardening wave 6, KH-084).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StateStats {
    /// PID decisions remembered (`handled`).
    pub handled_pids: usize,
    /// Frozen records offered to the tray.
    pub frozen_records: usize,
    /// PIDs currently suspended.
    pub frozen_pids: usize,
    /// Alert history entries.
    pub alerts: usize,
    /// Alerts raised but not answered yet.
    pub pending_alerts: u32,
    /// User decisions in the audit trail.
    pub actions: usize,
    /// Processes the scorer tracks.
    pub tracked_processes: usize,
    /// PID decisions dropped by the cap.
    pub evicted_handled: u64,
    /// Backwords clock steps the scorer absorbed (the wall clock is not monotonic).
    pub clock_rewinds: u64,
    /// Events dropped because a clock step put them in the future.
    pub dropped_on_rewind: u64,
    /// Frozen records dropped by the cap.
    pub evicted_records: u64,
    /// Alerts dropped by the cap.
    pub evicted_alerts: u64,
    /// Actions dropped by the cap.
    pub evicted_actions: u64,
}

impl StateStats {
    /// One-line, greppable summary for the service log.
    pub fn summary(&self) -> String {
        format!(
            "handled={} records={} frozen={} alerts={}/{} actions={} scored={} evicted={},{},{},{} rewinds={}/{}",
            self.handled_pids,
            self.frozen_records,
            self.frozen_pids,
            self.pending_alerts,
            self.alerts,
            self.actions,
            self.tracked_processes,
            self.evicted_handled,
            self.evicted_records,
            self.evicted_alerts,
            self.evicted_actions,
            self.clock_rewinds,
            self.dropped_on_rewind
        )
    }
}

/// Detection runtime.
pub struct Runtime<C: ProcessControl, N: NetworkIsolator> {
    pipeline: DefenderPipeline<C, N>,
    scorer: BehavioralScorer,
    filter: Box<dyn FastPathFilter>,
    protected: HashSet<u32>,
    frozen: HashSet<u32>,
    /// PIDs whose suspend failed but whose WFP network block is active (issue #35). They are
    /// listed for the tray exactly like frozen ones and cleared by the same action, but they
    /// are not in `frozen` (nothing to resume).
    isolated: HashSet<u32>,
    /// Frozen root → the descendants suspended with it. Whatever ends the root's freeze
    /// (resume, terminate, shutdown) has to end theirs, or they stay suspended until reboot.
    frozen_children: HashMap<u32, Vec<u32>>,
    handled: HashMap<u32, HandledProcess>,
    records: Vec<FrozenRecord>,
    alerts: Vec<AlertEvent>,
    actions: Vec<ActionOutcome>,
    /// Alerts raised but not yet answered by the user (`alerts` itself is a bounded
    /// history, so its length cannot be used for this any more).
    pending_alerts: u32,
    /// Caps for the collections above (see [`RuntimeConfig`]).
    max_handled_pids: usize,
    max_records: usize,
    max_alerts: usize,
    max_actions: usize,
    /// Last time stale PID decisions were swept.
    last_handled_prune_ms: u64,
    /// Counters for what the caps threw away (logged, never silent).
    evicted_handled: u64,
    evicted_records: u64,
    evicted_alerts: u64,
    evicted_actions: u64,
    allowlist: Arc<AllowlistStore>,
    intel: Option<Arc<IntelService>>,
    ignored: u64,
    /// Never-freeze table (OS / AV / cloud sync / BlackWall itself), matched by image *and*
    /// directory so a payload named `svchost.exe` in `%TEMP%` is not excluded (KH-077).
    exclusions: ExclusionTable,
    /// Bounds how often the two weak signals (high-entropy write, rename burst) may be
    /// scored: archive work and archive unpacking must never add up to a freeze (KH-091).
    weak: WeakSignalGuard,
    /// Path of the upgrade hand-off marker, when the program updater is in use.
    ///
    /// Read only when the candidate image is `msiexec.exe`, so the file is not touched on any
    /// ordinary canary event; when an upgrade is in flight it turns the installer into an
    /// `excluded_upgrade_installer` instead of a suspect (`blackwall_core::upgrade`).
    upgrade_marker: Option<PathBuf>,
    /// Phase 4: process lineage keyed by `(pid, create_time)`, fed by ETW `ProcessStart`/
    /// `ProcessStop` and Toolhelp snapshots. Gives every worker of one attack tree the same
    /// `ProcessGroupId` (its Attack Root's pid) so split signals sum into one group score.
    lineage: LineageTable,
    /// Phase 4: fixed-size per-tree distinct-read tracker (Gate 1 of the exfiltration gate).
    exfil: ExfilReadTracker,
    /// Phase 4: OS socket view for Gate 2 (`GetExtendedTcpTable` / `SetTcpEntry` on Windows).
    sockets: Box<dyn SocketInspector>,
    /// Phase 4 CI hook: `127.0.0.1:<port>` is scored as external when set.
    loopback_test_port: Option<u16>,
    /// Phase 4: folders whose files count for the distinct-read tracker.
    protected_roots: Vec<PathBuf>,
    /// Phase 4 (Task 4-4): Before/After magic-header guard (512-slot LRU).
    header_guard: HeaderDestructionGuard,
}

impl<C: ProcessControl, N: NetworkIsolator> Runtime<C, N> {
    /// Builds a runtime around already-constructed OS layers.
    pub fn new(
        config: RuntimeConfig,
        control: C,
        isolator: N,
        filter: Box<dyn FastPathFilter>,
    ) -> Self {
        let mut protected: HashSet<u32> = config.protected_pids.iter().copied().collect();
        protected.insert(0);
        protected.insert(MIN_PROTECTED_PID);
        protected.insert(std::process::id());

        let scorer = BehavioralScorer::new();
        let pipeline = DefenderPipeline::new(control, isolator, config.quarantine_root);
        Self {
            pipeline,
            scorer,
            filter,
            protected,
            frozen: HashSet::new(),
            isolated: HashSet::new(),
            frozen_children: HashMap::new(),
            handled: HashMap::new(),
            records: Vec::new(),
            alerts: Vec::new(),
            actions: Vec::new(),
            pending_alerts: 0,
            max_handled_pids: config.max_handled_pids.max(1),
            max_records: config.max_frozen_records.max(1),
            max_alerts: config.max_alerts.max(1),
            max_actions: config.max_actions.max(1),
            last_handled_prune_ms: 0,
            evicted_handled: 0,
            evicted_records: 0,
            evicted_alerts: 0,
            evicted_actions: 0,
            allowlist: Arc::new(AllowlistStore::in_memory()),
            intel: None,
            ignored: 0,
            exclusions: ExclusionTable::for_this_process(),
            weak: WeakSignalGuard::new(),
            upgrade_marker: None,
            lineage: {
                let mut lineage = LineageTable::new(default_system_root());
                // Phase 4: protected PIDs (service + --protect-pid harness PIDs) are trust
                // boundaries on the upward lineage walk.
                for pid in &config.protected_pids {
                    lineage.mark_boundary_pid(*pid);
                }
                lineage
            },
            exfil: ExfilReadTracker::new(),
            sockets: Box::new(NoSockets),
            loopback_test_port: None,
            protected_roots: Vec::new(),
            header_guard: HeaderDestructionGuard::new(),
        }
    }

    /// Phase 4: installs the OS socket inspector used by the exfiltration gate.
    pub fn set_socket_inspector(&mut self, inspector: Box<dyn SocketInspector>) {
        self.sockets = inspector;
    }

    /// Phase 4 CI hook: treats `127.0.0.1:<port>` as an external outbound destination.
    pub fn set_exfil_loopback_port(&mut self, port: Option<u16>) {
        self.loopback_test_port = port;
    }

    /// Phase 4: folders whose files count for the distinct-read tracker (`watch_dirs`).
    pub fn set_protected_roots(&mut self, roots: Vec<PathBuf>) {
        self.protected_roots = roots;
    }

    fn is_protected_path(&self, path: &Path) -> bool {
        let translated = dos_path(path);
        let text = translated
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        self.protected_roots.iter().any(|root| {
            let root = root
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            let root = root.trim_end_matches('\\');
            !root.is_empty() && (text == root || text.starts_with(&format!("{root}\\")))
        })
    }

    /// Phase 4 (Task 4-3), Gate 1: one data-read open by `pid` of `path` inside the window.
    ///
    /// Counts only protected-folder files by non-excluded processes. When the tree reads its
    /// 50th distinct file inside the window, `MassUniqueRead` (+45, once per group per
    /// window) is recorded and Gate 2 runs at once. Returns `Some` only when something scored.
    pub fn note_read_open(
        &mut self,
        pid: ProcessId,
        path: &Path,
        now_ms: u64,
    ) -> Option<EventVerdict> {
        let translated = dos_path(path);
        let path = translated.as_path();
        if self.protected.contains(&pid.as_u32())
            || !self.is_protected_path(path)
            || blackwall_core::high_entropy::is_dev_or_cache_path(path)
            || blackwall_core::high_entropy::is_temp_extension(path)
        {
            return None;
        }
        // Cheap image lookup first: every file create on the machine reaches here with a
        // protected path only rarely, and a Toolhelp snapshot per create would be far too
        // expensive when an attacker does 64 reads in a row.
        let root_image = self.image_for(pid, now_ms);
        if self.filter.skip_reason(pid, &root_image).is_some() {
            return None;
        }
        if self.exclusion_for(&root_image, now_ms).is_some() {
            return None;
        }
        let group = self.group_for(pid.as_u32());
        let verdict = self
            .exfil
            .note_read(group.as_u64(), pid.as_u32(), path, now_ms);
        match verdict {
            ReadVerdict::MassUniqueRead { .. } => {
                let snapshot =
                    self.scorer
                        .record(pid.as_u32(), group, Signal::MassUniqueRead, now_ms);
                if let Some(verdict) = self.evaluate_exfil_group(group, now_ms) {
                    return Some(verdict);
                }
                Some(EventVerdict::Watched {
                    pid: pid.as_u32(),
                    score: snapshot.score.max(45),
                })
            }
            _ => None,
        }
    }

    /// Phase 4 (Task 4-3), Gate 2: for an `ExfilSuspect` tree, ask the OS about every member's
    /// sockets. An active external session scores `ExfilOutboundConfirmed` (+65 → 110
    /// critical), tears the TCP session down (`SetTcpEntry`), adds the WFP remote-IP block
    /// (and an image block only for non-system binaries) and freezes the tree.
    fn evaluate_exfil_group(&mut self, group: ProcessGroupId, now_ms: u64) -> Option<EventVerdict> {
        if !self.exfil.is_suspect(group.as_u64(), now_ms) {
            return None;
        }
        let mut pids = self.lineage.pids_in_group(group.as_u64());
        if pids.is_empty() {
            if let Some((_, pid)) = self
                .exfil
                .suspects(now_ms)
                .into_iter()
                .find(|(candidate, _)| *candidate == group.as_u64())
            {
                pids.push(pid);
            }
        }
        for pid in pids {
            if self.protected.contains(&pid)
                || self.frozen.contains(&pid)
                || self.isolated.contains(&pid)
            {
                continue;
            }
            let mut root = self.describe_process(ProcessId(pid), now_ms);
            if !root.image_path.as_os_str().is_empty() {
                root.image_path = dos_path(&root.image_path);
            } else {
                root.image_path = self.image_for(ProcessId(pid), now_ms);
            }
            if let Some(entry) = self.handled.get(&pid) {
                let current = root.image_path.display().to_string();
                let recycled = !entry.image_path.is_empty()
                    && !current.is_empty()
                    && entry.image_path != current;
                if !recycled {
                    continue;
                }
            }
            if self
                .filter
                .skip_reason(ProcessId(pid), &root.image_path)
                .is_some()
                || self.exclusion_for(&root.image_path, now_ms).is_some()
            {
                continue;
            }
            let endpoints = self.sockets.active_remote(pid);
            let Some(endpoint) = endpoints
                .into_iter()
                .find(|endpoint| is_external_endpoint(endpoint, self.loopback_test_port))
            else {
                continue;
            };

            let snapshot = self
                .scorer
                .record(pid, group, Signal::ExfilOutboundConfirmed, now_ms);
            let snapshot = self.with_group_total(snapshot, now_ms);
            if snapshot.severity != Severity::Critical {
                continue;
            }
            self.exfil.clear_group(group.as_u64());
            // Priority 0: cut the open TCP stream now, then block the remote IP.
            let _ = self.sockets.disconnect_external(pid);
            let system_root = self.lineage.system_root().to_path_buf();
            let app_id = if !root.image_path.as_os_str().is_empty()
                && !is_system_binary(&root.image_path, &system_root)
            {
                Some(root.image_path.clone())
            } else {
                None
            };
            let _ = self.pipeline.isolator().block_remote_endpoint(
                ProcessId(pid),
                endpoint.remote,
                app_id.as_deref(),
            );
            return Some(self.respond_critical(
                ProcessId(pid),
                &root,
                &snapshot,
                &Trigger::Signal(Signal::ExfilOutboundConfirmed),
                now_ms,
                now_ms,
            ));
        }
        None
    }

    /// Phase 4 (Task 4-4): one ETW write-attributed event on `path`.
    ///
    /// First sight of a file in the magic cache (the write-open event): when the file is
    /// `>= 4 KiB` and its first bytes carry a known magic (`GGUF`, `Safetensors`, `SQLite`, `ZIP`,
    /// ...) its `KnownMagicKind` is remembered in the fixed 512-slot LRU. On a later event for
    /// the same path the first 4 KiB are re-read: magic gone **and** entropy `>= 7.2` scores
    /// `HeaderDestruction` (+45 per file → three files = 135 critical) and the tree is frozen by
    /// the normal critical response. SQLite transactions keep their magic (0), atomic-save
    /// renames produce a new valid file (0).
    pub fn note_file_write_event(
        &mut self,
        pid: ProcessId,
        path: &Path,
        now_ms: u64,
    ) -> Option<EventVerdict> {
        let translated = dos_path(path);
        let path = translated.as_path();
        if self.protected.contains(&pid.as_u32()) || !self.is_protected_path(path) {
            return None;
        }
        if blackwall_core::high_entropy::is_dev_or_cache_path(path) {
            self.header_guard.forget(path);
            return None;
        }
        let writer_image = self.image_for(pid, now_ms);
        if self.filter.skip_reason(pid, &writer_image).is_some()
            || self.exclusion_for(&writer_image, now_ms).is_some()
        {
            self.header_guard.forget(path);
            return None;
        }
        if self.header_guard.cache().peek(path).is_some() {
            let still_large = std::fs::metadata(path)
                .map(|meta| meta.is_file() && meta.len() >= HEADER_MIN_FILE_BYTES)
                .unwrap_or(false);
            if !still_large {
                self.header_guard.forget(path);
                return None;
            }
            let header = match read_header(path, HEADER_WINDOW_BYTES) {
                Some(bytes) => bytes,
                None => {
                    // Deleted or unreadable: nothing left to destroy.
                    self.header_guard.forget(path);
                    return None;
                }
            };
            let original = self.header_guard.check_header(path, &header)?;
            let _ = original;
            return Some(self.score_and_respond(
                pid,
                &writer_image,
                Signal::HeaderDestruction,
                &Trigger::Signal(Signal::HeaderDestruction),
                now_ms,
            ));
        }
        // Not tracked yet: a write-open on an existing file — capture its magic now.
        let Ok(meta) = std::fs::metadata(path) else {
            return None;
        };
        if !meta.is_file() || meta.len() < HEADER_MIN_FILE_BYTES {
            return None;
        }
        let first = read_header(path, 16)?;
        let _ = self.header_guard.note_write_open(path, meta.len(), &first);
        None
    }

    /// Phase 4: periodic Gate 2 sweep over `ExfilSuspect` trees (a tree can read 50 files and
    /// open its socket seconds later). Cheap when there is no suspect.
    pub fn check_exfil_suspects(&mut self, now_ms: u64) -> Vec<EventVerdict> {
        self.exfil.purge(now_ms);
        let suspects = self.exfil.suspects(now_ms);
        let mut verdicts = Vec::new();
        for (group, _) in suspects {
            if let Some(verdict) = self.evaluate_exfil_group(ProcessGroupId(group), now_ms) {
                verdicts.push(verdict);
            }
        }
        verdicts
    }

    /// Records a process start in the lineage table (ETW `ProcessStart` / snapshot).
    pub fn note_process(
        &mut self,
        pid: u32,
        parent_pid: u32,
        create_time_100ns: u64,
        image: Option<&Path>,
        now_ms: u64,
    ) -> ProcessKey {
        self.lineage
            .note_process(pid, parent_pid, create_time_100ns, image, now_ms)
    }

    /// Forgets a process that exited.
    pub fn note_process_exit(&mut self, pid: u32) -> bool {
        self.lineage.note_exit(pid)
    }

    /// Sets the OS system root the trust-boundary classifier compares against.
    pub fn set_system_root(&mut self, root: impl Into<PathBuf>) {
        self.lineage.set_system_root(root);
    }

    /// The lineage table in use (tests, diagnostics).
    pub fn lineage(&self) -> &LineageTable {
        &self.lineage
    }

    /// The Attack Root resolution for `pid`, when the process is tracked.
    pub fn attack_root_for(&self, pid: u32) -> Option<AttackRoot> {
        self.lineage
            .latest_key_for_pid(pid, u64::MAX)
            .map(|key| self.lineage.resolve_attack_root(key))
    }

    /// Process group a PID is scored under: its Attack Root's pid when lineage knows the
    /// tree, otherwise the PID itself.
    pub fn group_for(&self, pid: u32) -> ProcessGroupId {
        self.lineage
            .latest_key_for_pid(pid, u64::MAX)
            .map(|key| self.lineage.group_of(key))
            .unwrap_or_else(|| ProcessGroupId::for_pid(pid))
    }

    /// Folds a process-group total (sum over every PID of the Attack Root's tree) into the
    /// per-process snapshot so a split attack reaches Critical as one score.
    fn with_group_total(&self, snapshot: ScoreSnapshot, now_ms: u64) -> ScoreSnapshot {
        let group = self.scorer.group_score(snapshot.group, now_ms);
        if group.score > snapshot.score {
            ScoreSnapshot {
                score: group.score,
                severity: group.severity,
                contributions: group.contributions,
                ..snapshot
            }
        } else {
            snapshot
        }
    }

    /// Tells the runtime where the upgrade hand-off marker lives.
    pub fn set_upgrade_marker(&mut self, marker: impl Into<PathBuf>) {
        self.upgrade_marker = Some(marker.into());
    }

    /// The never-freeze decision for `image`, including the upgrade installer.
    ///
    /// The hand-off is consulted after the static table and only for the installer's name: an
    /// upgrade excuses exactly one program, and only while its marker is in force.
    fn exclusion_for(&self, image: &Path, now_ms: u64) -> Option<crate::exclusions::Exclusion> {
        if let Some(exclusion) = self.exclusions.classify(image) {
            return Some(exclusion);
        }
        let marker = self.upgrade_marker.as_ref()?;
        if !crate::exclusions::is_installer_image(image) {
            return None;
        }
        let handoff = blackwall_core::upgrade::active_handoff(marker, now_ms)?;
        if handoff.exempts_image(image, now_ms) {
            Some(crate::exclusions::Exclusion::UpgradeInstaller)
        } else {
            None
        }
    }

    /// What the weak-signal guard knows about `pid` (tests and the incident breakdown).
    pub fn weak_signal_facts(
        &self,
        pid: u32,
        now_ms: u64,
    ) -> blackwall_core::high_entropy::WeakSignalFacts {
        self.weak.facts(pid, now_ms)
    }

    /// The never-freeze table in use (tests and the doctor).
    pub fn exclusions(&self) -> &ExclusionTable {
        &self.exclusions
    }

    /// Replaces the never-freeze table (tests).
    pub fn set_exclusions(&mut self, table: ExclusionTable) {
        self.exclusions = table;
    }

    /// Shares a persistent allowlist with the "false positive: resume" path.
    pub fn set_allowlist(&mut self, allowlist: Arc<AllowlistStore>) {
        self.allowlist = allowlist;
    }

    /// The allowlist used by this runtime.
    pub fn allowlist(&self) -> &Arc<AllowlistStore> {
        &self.allowlist
    }

    /// Attaches the threat-intelligence gate (Bloom filter + SQLite + `yara-x`).
    ///
    /// Without it the runtime keeps its Phase 1 behaviour: canaries only, no intel lookups.
    pub fn set_intel(&mut self, intel: Arc<IntelService>) {
        self.intel = Some(intel);
    }

    /// The intelligence gate, when one is attached.
    pub fn intel(&self) -> Option<&Arc<IntelService>> {
        self.intel.as_ref()
    }

    /// Adds a PID that must never be suspended.
    pub fn protect(&mut self, pid: u32) {
        self.protected.insert(pid);
    }

    /// Access to the process layer (used by the pipe server to resume a false positive).
    pub fn control(&self) -> &C {
        self.pipeline.control()
    }

    /// Access to the network layer.
    pub fn isolator(&self) -> &N {
        self.pipeline.isolator()
    }

    /// Processes frozen so far.
    pub fn frozen_records(&self) -> &[FrozenRecord] {
        &self.records
    }

    /// Alerts raised so far.
    pub fn alerts(&self) -> &[AlertEvent] {
        &self.alerts
    }

    /// User decisions executed so far (audit trail).
    pub fn actions(&self) -> &[ActionOutcome] {
        &self.actions
    }

    /// Number of events that were ignored (fast-path statistics).
    pub fn ignored_events(&self) -> u64 {
        self.ignored
    }

    /// Current score of a process, if it is being tracked.
    pub fn score(&self, pid: u32, now_ms: u64) -> u32 {
        self.scorer.score(pid, now_ms)
    }

    /// Handles one file-system event.
    ///
    /// `now_ms` is a monotonic millisecond clock owned by the caller; using one clock for
    /// the whole process keeps the 10-second window and the report timestamps consistent.
    pub fn on_file_event(&mut self, event: &FileEvent, now_ms: u64) -> EventVerdict {
        if !is_canary_event(event) {
            self.ignored += 1;
            return EventVerdict::Ignored("not_a_canary");
        }
        if !self.protected_roots.is_empty() {
            let in_root = self.is_protected_path(&event.path)
                || event
                    .old_path
                    .as_deref()
                    .is_some_and(|old| self.is_protected_path(old));
            if !in_root {
                self.ignored += 1;
                return EventVerdict::Ignored("outside_protected_roots");
            }
        }

        let Some(pid) = event.pid else {
            self.ignored += 1;
            return EventVerdict::Ignored("unattributed");
        };

        if self.protected.contains(&pid.as_u32()) {
            return EventVerdict::Ignored("protected_process");
        }

        let mut root = self.describe_process(pid, now_ms);
        if !root.image_path.as_os_str().is_empty() {
            root.image_path = dos_path(&root.image_path);
        } else {
            root.image_path = self.image_for(pid, now_ms);
        }
        let image_path = root.image_path.clone();

        if let Some(reason) = self.filter.skip_reason(pid, &image_path) {
            return EventVerdict::Ignored(reason);
        }
        // The OS, the anti-virus, a cloud-sync client or BlackWall itself touching a decoy is
        // not an attack: those programs read and replace files for a living, and a
        // catalog-signed binary can look unsigned to the Authenticode fast path (KH-077).
        if let Some(exclusion) = self.exclusion_for(&image_path, now_ms) {
            return EventVerdict::Ignored(exclusion.reason());
        }

        let group = self.group_for(pid.as_u32());
        let snapshot = self
            .scorer
            .record(pid.as_u32(), group, Signal::CanaryModify, now_ms);
        // The strongest evidence there is, remembered for the weak-signal guard: a canary
        // touch makes the next high-entropy write on a `.zip` score instead of being
        // dismissed as archive work.
        self.weak.note_canary(pid.as_u32(), now_ms);

        // `Score >= 60` is the Slow-Path band: the image is worth a digest lookup and, for
        // a suspicious process, a `yara-x` scan. A match adds +100 and escalates to Critical
        // in the same call (TDD 3.1.B / 4.1).
        let snapshot = self.maybe_intel_escalation(pid, &root, snapshot, event.at_ms, now_ms);
        // Multi-process group total: a canary touch by one worker plus the workers' other
        // signals is one Critical score for the whole Attack Root tree.
        let snapshot = self.with_group_total(snapshot, now_ms);

        if snapshot.severity != Severity::Critical {
            return EventVerdict::Suspicious {
                pid: pid.as_u32(),
                score: snapshot.score,
            };
        }

        self.respond_critical(
            pid,
            &root,
            &snapshot,
            &Trigger::CanaryFile(event.path.clone()),
            event.at_ms,
            now_ms,
        )
    }

    /// Handles one behavioural signal that is not a canary event.
    ///
    /// This is the entry point the Phase 2 ETW consumer (and the tests) use for
    /// `MassModifyOrExtChange`, `EntropySpike`, `RecoveryDisableCmd`, `C2NetworkAttempt` and
    /// `WatchdogKillAttempt`: the signal is scored, and if it pushes the process into the
    /// suspicious band the intelligence layer is consulted before anything is frozen.
    pub fn on_signal(
        &mut self,
        pid: ProcessId,
        image: &Path,
        signal: Signal,
        now_ms: u64,
    ) -> EventVerdict {
        // The two weak signals are gated here too, not only in the path-aware entry points: a
        // caller that passes `EntropySpike` without saying which file was written must not be
        // able to score an archive save, and no caller may score one PID's weak signal twice
        // inside a window (KH-091).
        match signal {
            Signal::EntropySpike => {
                let verdict = self
                    .weak
                    .judge_entropy(pid.as_u32(), Path::new(""), false, now_ms);
                if !verdict.records() {
                    return EventVerdict::Ignored(verdict.reason());
                }
            }
            Signal::MassModifyOrExtChange if !self.weak.note_direct_burst(pid.as_u32(), now_ms) => {
                return EventVerdict::Ignored("rename_burst_already_counted");
            }
            _ => {}
        }

        let trigger = if signal == Signal::WatchdogKillAttempt {
            Trigger::WatchdogKill
        } else {
            Trigger::Signal(signal)
        };
        self.score_and_respond(pid, image, signal, &trigger, now_ms)
    }

    /// Scores one signal for `pid` and responds when it is critical.
    ///
    /// Everything that produces a signal funnels through here, so the protected-PID check,
    /// the signature/allowlist fast path, the never-freeze table, the intelligence escalation
    /// and the response are the same sequence no matter which observer saw the event.
    fn score_and_respond(
        &mut self,
        pid: ProcessId,
        image: &Path,
        signal: Signal,
        trigger: &Trigger,
        now_ms: u64,
    ) -> EventVerdict {
        if self.protected.contains(&pid.as_u32()) {
            return EventVerdict::Ignored("protected_process");
        }
        let caller_image = if image.as_os_str().is_empty() {
            PathBuf::new()
        } else {
            dos_path(image)
        };
        if !caller_image.as_os_str().is_empty() {
            if let Some(reason) = self.filter.skip_reason(pid, &caller_image) {
                return EventVerdict::Ignored(reason);
            }
            if let Some(exclusion) = self.exclusion_for(&caller_image, now_ms) {
                return EventVerdict::Ignored(exclusion.reason());
            }
        }

        // Prefer the image the OS reports for the PID; fall back to lineage/caller.
        let mut root = self.describe_process(pid, now_ms);
        if !root.image_path.as_os_str().is_empty() {
            root.image_path = dos_path(&root.image_path);
        } else {
            let fallback = self.image_for(pid, now_ms);
            root.image_path = if !fallback.as_os_str().is_empty() {
                fallback
            } else {
                caller_image.clone()
            };
        }
        if !root.image_path.as_os_str().is_empty() && root.image_path != caller_image {
            if let Some(reason) = self.filter.skip_reason(pid, &root.image_path) {
                return EventVerdict::Ignored(reason);
            }
            if let Some(exclusion) = self.exclusion_for(&root.image_path, now_ms) {
                return EventVerdict::Ignored(exclusion.reason());
            }
        } else if caller_image.as_os_str().is_empty() {
            if let Some(exclusion) = self.exclusion_for(&root.image_path, now_ms) {
                return EventVerdict::Ignored(exclusion.reason());
            }
        }

        let group = self.group_for(pid.as_u32());
        let snapshot = self.scorer.record(pid.as_u32(), group, signal, now_ms);
        let snapshot = escalate_definitive_signal(snapshot, signal);
        let snapshot = self.maybe_intel_escalation(pid, &root, snapshot, now_ms, now_ms);
        let snapshot = self.with_group_total(snapshot, now_ms);
        let snapshot = escalate_definitive_signal(snapshot, signal);

        match snapshot.severity {
            Severity::Critical => {
                self.respond_critical(pid, &root, &snapshot, trigger, now_ms, now_ms)
            }
            Severity::Suspicious => EventVerdict::Suspicious {
                pid: pid.as_u32(),
                score: snapshot.score,
            },
            Severity::Normal => EventVerdict::Watched {
                pid: pid.as_u32(),
                score: snapshot.score,
            },
        }
    }

    /// Phase 4 (Task 4-2): a Read-Canary honey-token was opened for data (or a hardlink was
    /// attempted on it). Scores `ReadCanaryAccess` (+100, immediate freeze).
    pub fn on_read_canary(
        &mut self,
        pid: ProcessId,
        image: &Path,
        path: &Path,
        now_ms: u64,
    ) -> EventVerdict {
        let _ = path;
        self.score_and_respond(
            pid,
            image,
            Signal::ReadCanaryAccess,
            &Trigger::Signal(Signal::ReadCanaryAccess),
            now_ms,
        )
    }

    /// Phase 4 (Task 4-4): the minifilter denied a volume lock/dismount/direct write.
    /// Scores `VolumeTamper` (+100, immediate freeze).
    pub fn on_volume_tamper(&mut self, pid: ProcessId, image: &Path, now_ms: u64) -> EventVerdict {
        self.score_and_respond(
            pid,
            image,
            Signal::VolumeTamper,
            &Trigger::Signal(Signal::VolumeTamper),
            now_ms,
        )
    }

    /// Handles a `KilledProcessCanary` watchdog kill attempt (TDD 3.1, `+90`).
    ///
    /// A decoy only ever dies when something attacked it, so this signal is escalated to a
    /// critical response even though its TDD weight (90) is below the 100 threshold: the
    /// score stays honest in the incident report, the *severity* is raised. That is the
    /// Phase 2 DoD line "a decoy kill attempt freezes the attacking process immediately".
    pub fn on_watchdog_kill(&mut self, pid: ProcessId, image: &Path, now_ms: u64) -> EventVerdict {
        self.on_signal(pid, image, Signal::WatchdogKillAttempt, now_ms)
    }

    /// Handles one high-entropy write by `pid` into `written`.
    ///
    /// The entry point for an entropy observer (ETW `Kernel-File` naming the file object, or
    /// the watcher's sampling pass). It is *not* an event handler that scores unconditionally:
    /// [`blackwall_core::high_entropy::WeakSignalGuard`] refuses archive and document formats
    /// (`benign_container`) and scores at most once per scoring window, so a program saving
    /// three `.zip` files in ten seconds cannot add up to a freeze (KH-091).
    pub fn on_entropy_write(
        &mut self,
        pid: ProcessId,
        image: &Path,
        written: &Path,
        canary_hit: bool,
        now_ms: u64,
    ) -> EventVerdict {
        if self.protected.contains(&pid.as_u32()) {
            return EventVerdict::Ignored("protected_process");
        }
        if let Some(reason) = self.filter.skip_reason(pid, image) {
            return EventVerdict::Ignored(reason);
        }
        if let Some(exclusion) = self.exclusion_for(image, now_ms) {
            return EventVerdict::Ignored(exclusion.reason());
        }

        let verdict = self
            .weak
            .judge_entropy(pid.as_u32(), written, canary_hit, now_ms);
        if !verdict.records() {
            // Not scored, but never silent: the reason travels with the PID's facts so the
            // next incident for this process can say why the evidence was refused.
            return EventVerdict::Ignored(verdict.reason());
        }

        self.score_and_respond(
            pid,
            image,
            Signal::EntropySpike,
            &Trigger::Signal(Signal::EntropySpike),
            now_ms,
        )
    }

    /// Feeds one ordinary file event to the weak-signal guard (called for **every** event).
    ///
    /// Only two things are learned here and both are cheap — one window lookup per event:
    /// a canary touch (`note_canary`) and a rename to a non-container name. When the renames
    /// reach [`blackwall_core::high_entropy::RENAME_BURST_MIN`] the burst signal is scored
    /// through [`Self::on_signal`] (once per window), which resolves the image and applies the
    /// never-freeze table before anything is suspended. Returns the verdict only for the rare
    /// event that scored something, so the caller logs bursts and nothing else (KH-084).
    pub fn note_file_activity(&mut self, event: &FileEvent, now_ms: u64) -> Option<EventVerdict> {
        let pid = event.pid?.as_u32();
        if is_canary_event(event) {
            self.weak.note_canary(pid, now_ms);
            return None;
        }
        if event.action != blackwall_core::traits::FileAction::Renamed {
            return None;
        }
        let verdict =
            self.weak
                .note_rename(Some(pid), event.old_path.as_deref(), &event.path, now_ms);
        let RenameVerdict::Burst { .. } = verdict else {
            return None;
        };
        Some(self.score_and_respond(
            ProcessId(pid),
            Path::new(""),
            Signal::MassModifyOrExtChange,
            &Trigger::Signal(Signal::MassModifyOrExtChange),
            now_ms,
        ))
    }

    /// Evaluates one executable against the intelligence layer and responds on a match.
    ///
    /// This is the API the process-start path uses (Phase 2 ETW `ProcessStart`, or a manual
    /// scan): the answer is returned even when nothing matched, so the caller can log how
    /// many SQLite reads and rule scans the decision cost.
    pub fn on_binary(&mut self, pid: ProcessId, image: &Path, now_ms: u64) -> IntelVerdict {
        if self.protected.contains(&pid.as_u32()) {
            return IntelVerdict::Ignored("protected_process");
        }
        if let Some(reason) = self.filter.skip_reason(pid, image) {
            return IntelVerdict::Ignored(reason);
        }
        if let Some(exclusion) = self.exclusions.classify(image) {
            return IntelVerdict::Ignored(exclusion.reason());
        }
        let Some(intel) = self.intel.clone() else {
            return IntelVerdict::Ignored("intel_disabled");
        };

        let answer = match intel.evaluate(image, ScanDepth::Deep, (now_ms / 1_000) as i64) {
            Ok(answer) => answer,
            Err(_) => return IntelVerdict::Ignored("intel_error"),
        };
        if !answer.verdict.is_match() {
            return IntelVerdict::Clean(Box::new(answer));
        }

        let root = ProcessInfo::root(pid.as_u32(), image.display().to_string(), 0);
        let group = self.group_for(pid.as_u32());
        let snapshot =
            self.scorer
                .record(pid.as_u32(), group, Signal::ThreatIntelOrYaraMatch, now_ms);
        match self.respond_critical(pid, &root, &snapshot, &Trigger::BinaryScan, now_ms, now_ms) {
            EventVerdict::Frozen(outcome) => IntelVerdict::Frozen(outcome),
            _ => IntelVerdict::AlreadyFrozen { pid: pid.as_u32() },
        }
    }

    /// Runs the deep intel evaluation when the score is in the suspicious band.
    ///
    /// Returns the (possibly escalated) snapshot: a known hash or a rule match records
    /// [`Signal::ThreatIntelOrYaraMatch`] (+100), which turns a 60..99 process into Critical
    /// without a second detection event.
    fn maybe_intel_escalation(
        &mut self,
        pid: ProcessId,
        root: &ProcessInfo,
        snapshot: ScoreSnapshot,
        signal_at_ms: u64,
        now_ms: u64,
    ) -> ScoreSnapshot {
        if snapshot.severity != Severity::Suspicious {
            return snapshot;
        }
        let Some(intel) = self.intel.clone() else {
            return snapshot;
        };
        if root.image_path.as_os_str().is_empty() {
            return snapshot;
        }

        let Ok(answer) = intel.evaluate(&root.image_path, ScanDepth::Deep, (now_ms / 1_000) as i64)
        else {
            // A lookup failure must never be read as "clean", but it also must not stop the
            // ordinary canary path; the caller still gets the pre-intel score.
            return snapshot;
        };
        if !answer.verdict.is_match() {
            return snapshot;
        }

        self.scorer.record(
            pid.as_u32(),
            snapshot.group,
            Signal::ThreatIntelOrYaraMatch,
            signal_at_ms,
        )
    }

    /// Runs the freeze → isolate → dump pipeline for a critical score and writes the
    /// artifacts. One response per process (KH-019).
    fn respond_critical(
        &mut self,
        pid: ProcessId,
        root: &ProcessInfo,
        snapshot: &ScoreSnapshot,
        trigger: &Trigger,
        signal_at_ms: u64,
        now_ms: u64,
    ) -> EventVerdict {
        // One decision per process: without this, a process whose suspend failed (already
        // gone, or a leftover notification burst from a terminated process) would re-run
        // the whole response on every further event and pile up empty records (KH-019).
        // Stale decisions are swept first so a PID recycled long after the burst is a new
        // suspect again, and the map cannot grow with the uptime.
        self.prune_handled(now_ms);
        if let Some(entry) = self.handled.get(&pid.as_u32()) {
            let image_path = &root.image_path;
            let recycled = !entry.image_path.is_empty()
                && !image_path.as_os_str().is_empty()
                && entry.image_path != image_path.display().to_string();
            if !recycled {
                return EventVerdict::AlreadyFrozen { pid: pid.as_u32() };
            }
            // The PID now belongs to a different image: treat it as a new suspect.
            self.handled.remove(&pid.as_u32());
        }

        let alert = self.build_alert(root, snapshot, signal_at_ms, now_ms);
        let started = std::time::Instant::now();
        let response = self.pipeline.respond(&alert);
        let latency_ms = started.elapsed().as_millis() as u64;
        // What the few milliseconds before `respond` cost: the wall clock the caller already
        // uses, so this is the same "how long after the canary changed" a user would count.
        let detect_to_respond_ms = now_ms.saturating_sub(signal_at_ms);
        let freeze_latency_ms = response.timings.freeze_latency_ms;

        let mut artifacts = None;
        let mut artifact_error = None;
        if let Some(dir) = &response.quarantine_dir {
            let mut reported = alert.clone();
            reported.frozen = response.fully_frozen;
            // Why an allowlisted path was frozen anyway (hardening wave 7): the user's decision
            // was recorded for another binary, so it does not apply — and that has to be in the
            // incident, not only in a log line, or the dashboard shows a freeze with no reason.
            let allowlist_evidence = self.allowlist_evidence(root, now_ms);
            // Why the score justified the freeze (hardening wave 8): the arithmetic plus the
            // measurements behind it, so the banner and the support bundle can answer "why".
            let breakdown = self.score_breakdown_for(root, &alert, trigger, now_ms);
            let spawn_broker_boundary = self
                .attack_root_for(root.pid.as_u32())
                .is_some_and(|root| root.spawn_broker_boundary);
            match artifacts::write_quarantine_artifacts_full(
                dir,
                &reported,
                &response,
                latency_ms,
                now_ms,
                artifacts::IncidentEvidence {
                    allowlist: allowlist_evidence.as_ref(),
                    breakdown: Some(&breakdown),
                    spawn_broker_boundary,
                },
            ) {
                Ok(report) => artifacts = Some(report),
                Err(err) => artifact_error = Some(err.to_string()),
            }
        }

        let mut alert = alert;
        alert.frozen = response.fully_frozen;
        alert.quarantine_dir = response
            .quarantine_dir
            .as_ref()
            .map(|dir| dir.display().to_string());

        if response.fully_frozen {
            self.frozen.insert(pid.as_u32());
            self.isolated.remove(&pid.as_u32());
            let children: Vec<u32> = response
                .suspended_pids()
                .into_iter()
                .filter(|child| *child != pid.as_u32())
                .collect();
            if !children.is_empty() {
                self.frozen_children.insert(pid.as_u32(), children);
            }
            // Only a process that is really suspended is listed by the tray: a failed
            // suspend means nothing is frozen and the user has nothing to decide.
            self.push_record(FrozenRecord {
                pid: pid.as_u32(),
                group_id: alert.group_id,
                image_path: alert.image_path.clone(),
                score: alert.score,
                frozen_at_ms: now_ms,
                dump_path: response.dump.as_ref().map(|dump| dump.path.clone()),
                quarantine_dir: response.quarantine_dir.clone(),
                suspended: true,
            });
        } else if response.isolated_without_freeze() {
            // Issue #35: `NtSuspendProcess` failed on a protected process but the WFP block
            // landed. The block is a real containment: keep the PID and image on record (with
            // its incident folder) so the tray lists it and `[오탐: 재개]` lifts the block
            // without a service restart.
            self.isolated.insert(pid.as_u32());
            self.push_record(FrozenRecord {
                pid: pid.as_u32(),
                group_id: alert.group_id,
                image_path: alert.image_path.clone(),
                score: alert.score,
                frozen_at_ms: now_ms,
                dump_path: None,
                quarantine_dir: response.quarantine_dir.clone(),
                suspended: false,
            });
        }
        self.handled.insert(
            pid.as_u32(),
            HandledProcess {
                image_path: alert.image_path.clone(),
                recorded_at_ms: now_ms,
            },
        );
        self.push_alert(alert.clone());

        // Phase 2: the incident also lands in SQLite, so the tray/timeline can query it
        // without walking the quarantine directories.
        if let (Some(intel), Some(dir)) = (self.intel.as_ref(), response.quarantine_dir.as_ref()) {
            let action = if response.fully_frozen {
                "FROZEN_DUMPED_ISOLATED"
            } else if response.isolated_without_freeze() {
                "ISOLATED_ONLY"
            } else {
                "RESPONSE_INCOMPLETE"
            };
            let recorded = intel.record_incident(&blackwall_intel::db::NewIncident {
                pid: alert.pid,
                image_path: alert.image_path.clone(),
                sha256: alert.sha256.clone(),
                score: alert.score,
                action_taken: action.to_string(),
                quarantine_dir: dir.display().to_string(),
                created_at: (now_ms / 1_000) as i64,
            });
            // The response stands either way; only the timeline loses this incident, so the
            // detection's own log has to say it.
            if let Err(err) = recorded {
                let note = format!("incident_db: {err}");
                artifact_error = Some(match artifact_error.take() {
                    Some(earlier) => format!("{earlier}; {note}"),
                    None => note,
                });
            }
        }

        EventVerdict::Frozen(Box::new(DetectionOutcome {
            alert,
            response,
            artifacts,
            artifact_error,
            latency_ms,
            freeze_latency_ms,
            detect_to_respond_ms,
        }))
    }

    /// The allowlist verdict for `root`, when it is the reason this program was not skipped.
    ///
    /// `HashMismatch` is checked by the fast path on every event and the freeze happens anyway;
    /// this reads the same decision a second time (the digest is cached, so it costs nothing) to
    /// put the *expected* and *actual* digests into the incident. Anything else — verified,
    /// unlisted, unreadable — has no place in the report.
    fn allowlist_evidence(
        &self,
        root: &ProcessInfo,
        now_ms: u64,
    ) -> Option<artifacts::AllowlistSection> {
        if root.image_path.as_os_str().is_empty() {
            return None;
        }
        // The quiet verdict: the fast path has already counted this mismatch, and the report
        // needs the digests, not a second entry in the audit counter.
        match self.allowlist.verdict_quietly(&root.image_path) {
            AllowlistMatch::HashMismatch { expected, actual } => {
                // Wave 9: the digests alone cannot tell "Chrome updated itself" from "a
                // dropper replaced my backup agent". The evidence the service already has —
                // the signature of the file that is there now, the shape of its folder, and
                // the age of the approval — travels with the incident so the banner can give
                // the two branches different instructions.
                let entry = self.allowlist.entry_for(&root.image_path);
                let signature = if whitelist::available() {
                    match whitelist::verify_authenticode(&root.image_path) {
                        whitelist::Verdict::Signed => "signed",
                        whitelist::Verdict::Unsigned => "unsigned",
                        whitelist::Verdict::Unknown => "unknown",
                    }
                } else {
                    "unavailable"
                };
                let triage = crate::allowlist::MismatchTriage::build(
                    root.image_path.display().to_string(),
                    expected,
                    actual,
                    entry.as_ref(),
                    signature,
                    now_ms,
                );
                Some(artifacts::AllowlistSection::from_triage(&triage))
            }
            _ => None,
        }
    }

    /// The score arithmetic and the measurements behind it, for `incident.json`.
    ///
    /// Three of the four facts come from the fast path rather than from the scorer, and they
    /// are the ones a user asks about: was the file signed, was the program on the never-freeze
    /// table, and what does *my* allowlist say about it. The Authenticode verdict costs one
    /// `WinVerifyTrust` call and only on a freeze, never on the hot path.
    fn score_breakdown_for(
        &self,
        root: &ProcessInfo,
        alert: &AlertEvent,
        trigger: &Trigger,
        now_ms: u64,
    ) -> artifacts::ScoreBreakdown {
        let facts = self.weak.facts(root.pid.as_u32(), now_ms);
        let authenticode = if root.image_path.as_os_str().is_empty() {
            "unknown".to_string()
        } else {
            match whitelist::verify_authenticode(&root.image_path) {
                whitelist::Verdict::Signed => "signed".to_string(),
                whitelist::Verdict::Unsigned => "unsigned".to_string(),
                whitelist::Verdict::Unknown => "unknown".to_string(),
            }
        };
        let allowlist = if root.image_path.as_os_str().is_empty() {
            None
        } else {
            Some(
                self.allowlist
                    .verdict_quietly(&root.image_path)
                    .label()
                    .to_string(),
            )
        };
        let mut suppressed = Vec::new();
        if let Some(reason) = facts.suppressed_entropy {
            suppressed.push(format!("entropy_spike: {reason}"));
        }
        let escalated = alert.severity == Severity::Critical
            && alert.score < blackwall_core::scorer::CRITICAL_THRESHOLD;
        artifacts::score_breakdown(
            alert,
            &artifacts::BreakdownInput {
                trigger: trigger.name().to_string(),
                trigger_path: trigger.path().map(|path| path.display().to_string()),
                rename_burst: facts.suspect_renames,
                suppressed,
                authenticode,
                exclusion: "not_excluded".to_string(),
                allowlist,
                escalated,
            },
        )
    }

    /// Builds a status snapshot for the tray / pipe server.
    pub fn status_snapshot(
        &self,
        service_version: &str,
        uptime_secs: u64,
        watched_directories: &[PathBuf],
        now_ms: u64,
    ) -> StatusSnapshot {
        StatusSnapshot {
            protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
            service_version: service_version.to_string(),
            protected: true,
            host_isolated: matches!(
                self.pipeline.isolator().isolation_state(),
                IsolationState::HostIsolated
            ),
            uptime_secs,
            frozen_processes: self
                .records
                .iter()
                .map(|record| FrozenProcess {
                    pid: record.pid,
                    group_id: record.group_id,
                    image_path: record.image_path.clone(),
                    score: record.score,
                    frozen_at_ms: record.frozen_at_ms,
                    dump_path: record
                        .dump_path
                        .as_ref()
                        .map(|path| path.display().to_string()),
                    quarantine_dir: record
                        .quarantine_dir
                        .as_ref()
                        .map(|path| path.display().to_string()),
                    suspended: record.suspended,
                })
                .collect(),
            active_alerts: self.pending_alerts,
            watched_directories: watched_directories
                .iter()
                .map(|dir| dir.display().to_string())
                .collect(),
            captured_at_ms: now_ms,
            frozen_truncated: 0,
        }
    }

    /// Resumes every process this session froze and lifts per-process network blocks.
    ///
    /// Called on shutdown so a service restart never leaves a process suspended. Returns
    /// the PIDs that were resumed.
    pub fn shutdown(&mut self) -> Vec<u32> {
        let pids: Vec<u32> = self.frozen.iter().copied().collect();
        let mut resumed = Vec::new();
        for pid in &pids {
            let process = ProcessId(*pid);
            if self.pipeline.control().resume(process).is_ok() {
                resumed.push(*pid);
            }
            for child in self.frozen_children.remove(pid).unwrap_or_default() {
                if self.pipeline.control().resume(ProcessId(child)).is_ok() {
                    resumed.push(child);
                }
            }
            let _ = self.pipeline.isolator().unblock_process(process);
        }
        self.frozen.clear();
        // Network-only blocks (issue #35): nothing to resume, but lift the block explicitly.
        for pid in self.isolated.drain() {
            let _ = self.pipeline.isolator().unblock_process(ProcessId(pid));
        }
        resumed
    }

    /// Executes one explicit user decision and records it.
    ///
    /// Callers must have authorized the request first
    /// ([`crate::authz::authorize`]); this function only performs the OS work.
    pub fn dispatch(&mut self, action: &UserAction, now_ms: u64) -> ActionOutcome {
        let outcome = match action {
            UserAction::FalsePositiveResume {
                pid,
                add_to_whitelist,
                note,
            } => self.false_positive_resume(*pid, *add_to_whitelist, note.clone(), now_ms),
            UserAction::Terminate { pid, group_id } => self.terminate(*pid, *group_id, now_ms),
            UserAction::HostIsolate { .. } => self.isolate_host(),
            UserAction::HostUnisolate => self.unisolate_host(),
        };
        self.actions.push(outcome.clone());
        self.bound_actions();
        outcome
    }

    /// "False positive: resume" — resume the process, lift its WFP block and (optionally)
    /// allowlist the executable so it is never frozen again.
    ///
    /// The order is: resume (fastest relief for the user), unblock, allowlist. A failure
    /// at one step does not skip the next: a resumed process must never stay firewalled.
    pub fn false_positive_resume(
        &mut self,
        pid: u32,
        add_to_whitelist: bool,
        note: Option<String>,
        now_ms: u64,
    ) -> ActionOutcome {
        let process = ProcessId(pid);
        let record = self.record_for(pid).cloned();
        // A record written for an isolate-only response says nothing was suspended: calling
        // `NtResumeProcess` on it would only add a failure to a decision that has nothing to
        // resume (issue #35). The WFP block is the containment being lifted.
        let was_suspended = record.as_ref().is_none_or(|record| record.suspended);
        let mut details = Vec::new();
        let mut ok = true;

        if was_suspended {
            match self.pipeline.control().resume(process) {
                Ok(()) => details.push(format!("resume:{pid}:ok")),
                Err(err) => {
                    ok = false;
                    details.push(format!("resume:{pid}:fail({err})"));
                }
            }
            // A child may have been killed while it sat suspended, so its failure is reported
            // but does not fail the decision.
            for child in self.frozen_children.remove(&pid).unwrap_or_default() {
                match self.pipeline.control().resume(ProcessId(child)) {
                    Ok(()) => details.push(format!("resume:{child}:ok")),
                    Err(err) => details.push(format!("resume:{child}:fail({err})")),
                }
            }
        } else {
            self.frozen_children.remove(&pid);
            details.push(format!("resume:{pid}:skipped(not_suspended)"));
        }

        match self.pipeline.isolator().unblock_process(process) {
            Ok(()) => details.push(format!("unblock:{pid}:ok")),
            Err(err) => {
                ok = false;
                details.push(format!("unblock:{pid}:fail({err})"));
            }
        }

        if add_to_whitelist {
            let image_path = record
                .as_ref()
                .map(|record| record.image_path.clone())
                .unwrap_or_default();
            if image_path.is_empty() {
                // The user asked for an allowlist entry and got none: not an accepted outcome.
                ok = false;
                details.push("allowlist:skipped(no_image_path)".to_string());
            } else {
                let sha256 = if Path::new(&image_path).is_file() {
                    sha256_file(Path::new(&image_path))
                } else {
                    None
                };
                let entry = AllowlistEntry::new(image_path, sha256, note, now_ms);
                match self.allowlist.add(entry) {
                    Ok(count) => details.push(format!("allowlist:{count}")),
                    Err(err) => {
                        ok = false;
                        details.push(format!("allowlist:fail({err})"));
                    }
                }
            }
        }

        // The decision ends the freeze as far as this session is concerned, whatever the
        // OS said: leaving the PID in `frozen` would report a stale entry to the tray and
        // block a later freeze of a restarted process. The `handled` entry is dropped too,
        // so the same process is frozen again if it tampers with a decoy once more.
        self.frozen.remove(&pid);
        self.isolated.remove(&pid);
        self.handled.remove(&pid);
        self.forget_record(pid);
        self.pending_alerts = self.pending_alerts.saturating_sub(1);

        ActionOutcome {
            action: UserAction::FalsePositiveResume {
                pid,
                add_to_whitelist,
                note: None,
            }
            .name()
            .to_string(),
            pid: Some(pid),
            accepted: ok,
            detail: details.join("; "),
        }
    }

    /// Terminates a process on the user's explicit order (never from detection).
    ///
    /// When `group_id` names a different root, the children of this session's frozen tree
    /// are terminated too, so a multi-process sample cannot restart itself.
    pub fn terminate(&mut self, pid: u32, group_id: Option<u64>, _now_ms: u64) -> ActionOutcome {
        let process = ProcessId(pid);
        let mut details = Vec::new();

        let mut targets = vec![pid];
        if let Some(group) = group_id {
            if group != u64::from(pid) {
                if let Ok(tree) = self
                    .pipeline
                    .control()
                    .process_tree(process, MAX_TREE_DEPTH)
                {
                    for info in tree {
                        if info.pid.as_u32() != pid && !targets.contains(&info.pid.as_u32()) {
                            targets.push(info.pid.as_u32());
                        }
                    }
                }
            }
        }

        // The descendants frozen with this root go with it: left alone they would stay
        // suspended for good, because nothing lists them.
        for child in self.frozen_children.remove(&pid).unwrap_or_default() {
            if !targets.contains(&child) {
                targets.push(child);
            }
        }

        let mut ok = true;
        for target in &targets {
            match self.pipeline.control().terminate(ProcessId(*target)) {
                Ok(()) => details.push(format!("terminate:{target}:ok")),
                Err(err) => {
                    ok = false;
                    details.push(format!("terminate:{target}:fail({err})"));
                }
            }
            // Terminating a suspended process can leave its WFP block behind; drop it so a
            // later restart of the same binary is not silently firewalled.
            if let Err(err) = self.pipeline.isolator().unblock_process(ProcessId(*target)) {
                details.push(format!("unblock:{target}:fail({err})"));
            }
        }

        // Keep a marker for the dead PID: Windows delivers the directory notifications
        // still buffered for the process's open handles *after* it is gone, and those
        // events must not be mistaken for a new suspect (KH-019).
        let image_path = self
            .record_for(pid)
            .map(|record| record.image_path.clone())
            .unwrap_or_default();
        self.frozen.remove(&pid);
        self.isolated.remove(&pid);
        self.forget_record(pid);
        self.handled.insert(
            pid,
            HandledProcess {
                image_path,
                recorded_at_ms: _now_ms,
            },
        );
        self.pending_alerts = self.pending_alerts.saturating_sub(1);

        ActionOutcome {
            action: UserAction::Terminate {
                pid,
                group_id: None,
            }
            .name()
            .to_string(),
            pid: Some(pid),
            accepted: ok,
            detail: details.join("; "),
        }
    }

    /// Tray one-click host-wide emergency isolation (loopback/DHCP stay permitted).
    pub fn isolate_host(&mut self) -> ActionOutcome {
        let pid = None;
        match self.pipeline.isolate_host() {
            Ok(()) => ActionOutcome {
                action: "host_isolate".to_string(),
                pid,
                accepted: true,
                detail: "host_isolate:ok".to_string(),
            },
            Err(err) => ActionOutcome {
                action: "host_isolate".to_string(),
                pid,
                accepted: false,
                detail: format!("host_isolate:fail({err})"),
            },
        }
    }

    /// Lifts host-wide isolation.
    pub fn unisolate_host(&mut self) -> ActionOutcome {
        match self.pipeline.unisolate_host() {
            Ok(()) => ActionOutcome {
                action: "host_unisolate".to_string(),
                pid: None,
                accepted: true,
                detail: "host_unisolate:ok".to_string(),
            },
            Err(err) => ActionOutcome {
                action: "host_unisolate".to_string(),
                pid: None,
                accepted: false,
                detail: format!("host_unisolate:fail({err})"),
            },
        }
    }

    fn record_for(&self, pid: u32) -> Option<&FrozenRecord> {
        self.records.iter().find(|record| record.pid == pid)
    }

    fn forget_record(&mut self, pid: u32) {
        self.records.retain(|record| record.pid != pid);
    }

    /// Appends a frozen record, dropping the oldest when the cap is reached.
    ///
    /// The list is what the tray offers `[오탐: 재개]` for; the oldest entries are the ones
    /// the user already scrolled past, and `frozen` (the set that actually decides about a
    /// resume) is untouched.
    fn push_record(&mut self, record: FrozenRecord) {
        self.records.push(record);
        if self.records.len() > self.max_records {
            let excess = self.records.len() - self.max_records;
            self.records.drain(..excess);
            self.evicted_records = self.evicted_records.saturating_add(excess as u64);
        }
    }

    /// Appends an alert to the bounded history and counts it as unanswered.
    fn push_alert(&mut self, alert: AlertEvent) {
        self.alerts.push(alert);
        self.pending_alerts = self.pending_alerts.saturating_add(1);
        if self.alerts.len() > self.max_alerts {
            let excess = self.alerts.len() - self.max_alerts;
            self.alerts.drain(..excess);
            self.evicted_alerts = self.evicted_alerts.saturating_add(excess as u64);
        }
    }

    /// Trims the user-action audit trail to its cap.
    fn bound_actions(&mut self) {
        if self.actions.len() > self.max_actions {
            let excess = self.actions.len() - self.max_actions;
            self.actions.drain(..excess);
            self.evicted_actions = self.evicted_actions.saturating_add(excess as u64);
        }
    }

    /// Forgets PID decisions older than [`HANDLED_TTL_MS`] and enforces the entry cap.
    ///
    /// Called before every critical response (cheap: at most once per 5 s unless the map is
    /// full) and from the periodic housekeeping pass.
    fn prune_handled(&mut self, now_ms: u64) {
        if self.handled.len() < self.max_handled_pids
            && now_ms.saturating_sub(self.last_handled_prune_ms) < 5_000
        {
            return;
        }
        self.last_handled_prune_ms = now_ms;
        let ttl = HANDLED_TTL_MS;
        self.handled
            .retain(|_, entry| now_ms.saturating_sub(entry.recorded_at_ms) < ttl);
        if self.handled.len() >= self.max_handled_pids {
            // No ordering in the map: sort by the recorded time and drop the oldest.
            let mut decisions: Vec<(u32, u64)> = self
                .handled
                .iter()
                .map(|(pid, entry)| (*pid, entry.recorded_at_ms))
                .collect();
            decisions.sort_unstable_by_key(|(_, at)| *at);
            let excess = self.handled.len() - self.max_handled_pids + 1;
            for (pid, _) in decisions.into_iter().take(excess) {
                self.handled.remove(&pid);
            }
            self.evicted_handled = self.evicted_handled.saturating_add(excess as u64);
        }
    }

    /// Periodic housekeeping: sweeps expired PID decisions and scorer windows, drops frozen
    /// records whose process is no longer frozen, and trims every bounded collection.
    ///
    /// Returns the state sizes so the caller can log them (a service that runs for weeks
    /// must show a flat line here, not a rising one).
    pub fn prune_stale(&mut self, now_ms: u64) -> StateStats {
        self.prune_handled(now_ms);
        let frozen = self.frozen.clone();
        let isolated = self.isolated.clone();
        self.records
            .retain(|record| frozen.contains(&record.pid) || isolated.contains(&record.pid));
        // The isolated set follows the records the tray can still clear: a record evicted by
        // the cap is no longer offered, so it must not keep a hidden block alive in the set.
        let records = &self.records;
        self.isolated
            .retain(|pid| records.iter().any(|record| record.pid == *pid));
        while self.records.len() > self.max_records {
            self.records.remove(0);
            self.evicted_records = self.evicted_records.saturating_add(1);
        }
        while self.alerts.len() > self.max_alerts {
            self.alerts.remove(0);
            self.evicted_alerts = self.evicted_alerts.saturating_add(1);
        }
        self.bound_actions();
        self.scorer.purge_expired(now_ms);
        self.weak.prune(now_ms);
        self.state_stats()
    }

    /// Current sizes of the runtime's bounded collections.
    pub fn state_stats(&self) -> StateStats {
        StateStats {
            handled_pids: self.handled.len(),
            frozen_records: self.records.len(),
            frozen_pids: self.frozen.len(),
            alerts: self.alerts.len(),
            pending_alerts: self.pending_alerts,
            actions: self.actions.len(),
            tracked_processes: self.scorer.tracked_processes(),
            evicted_handled: self.evicted_handled,
            evicted_records: self.evicted_records,
            evicted_alerts: self.evicted_alerts,
            evicted_actions: self.evicted_actions,
            clock_rewinds: self.scorer.clock_rewinds(),
            dropped_on_rewind: self.scorer.dropped_on_rewind(),
        }
    }

    /// Takes the last backwards clock step the scorer absorbed, so it is logged once.
    pub fn take_clock_rewind(&mut self) -> Option<blackwall_core::scorer::ClockRewind> {
        self.scorer.take_clock_rewind()
    }

    /// Image path of `pid` from the ETW-fed lineage when known, else a single-process query
    /// on Windows (outside unit tests) and finally a Toolhelp snapshot.
    fn image_for(&self, pid: ProcessId, now_ms: u64) -> PathBuf {
        if let Some(key) = self.lineage.key_of_pid(pid.as_u32()) {
            if let Some(image) = self.lineage.image_of(key) {
                if !image.as_os_str().is_empty() {
                    return dos_path(image);
                }
            }
        }
        #[cfg(all(windows, not(test)))]
        if let Some(image) = crate::freezer::process_image(pid.as_u32()) {
            if !image.as_os_str().is_empty() {
                return dos_path(&image);
            }
        }
        dos_path(&self.describe_process(pid, now_ms).image_path)
    }

    fn describe_process(&self, pid: ProcessId, _now_ms: u64) -> ProcessInfo {
        // Issue #35: depth 0 returns only the Attack Root, so a detected descendant (DwarfAxe.exe
        // under MapleStory.exe) was not in the list and fell back to an empty image path — the
        // `detection` line logged `image_path=""` and the alert/tray row had no name. Ask for the
        // full tree and pick this PID out of it.
        match self.pipeline.control().process_tree(pid, MAX_TREE_DEPTH) {
            Ok(tree) => tree
                .into_iter()
                .find(|info| info.pid == pid)
                .unwrap_or_else(|| ProcessInfo::root(pid.as_u32(), String::new(), 0)),
            Err(err) => {
                let _: OsError = err;
                ProcessInfo::root(pid.as_u32(), String::new(), 0)
            }
        }
    }

    fn build_alert(
        &self,
        root: &ProcessInfo,
        snapshot: &ScoreSnapshot,
        signal_at_ms: u64,
        now_ms: u64,
    ) -> AlertEvent {
        let image_path = root.image_path.display().to_string();
        let sha256 = if root.image_path.is_file() {
            sha256_file(&root.image_path)
        } else {
            None
        };

        let signals = snapshot
            .contributions
            .iter()
            .map(|contribution| {
                SignalHit::new(contribution.signal, contribution.occurrences, signal_at_ms)
            })
            .collect();

        AlertEvent {
            event_id: format!("{now_ms}-{}", root.pid.as_u32()),
            pid: root.pid.as_u32(),
            group_id: snapshot.group.as_u64(),
            image_path,
            command_line: root.command_line.clone(),
            sha256,
            score: snapshot.score,
            severity: snapshot.severity,
            signals,
            detected_at_ms: now_ms,
            quarantine_dir: None,
            frozen: false,
        }
    }
}

/// Default OS system root used by the pure classifier when the platform has not supplied
/// the real one (Windows: `GetSystemWindowsDirectoryW`, wired in `main.rs`).
fn default_system_root() -> PathBuf {
    if cfg!(windows) {
        std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
    } else {
        PathBuf::from(r"C:\Windows")
    }
}

/// Raises the severity of signals that cannot be a false positive.
///
/// `WatchdogKillAttempt` means one of our decoys was killed. Like a canary write, nothing a
/// normal program does triggers it, so waiting for another +10 of score would just give the
/// attacker time. The weight (and therefore the reported score) is left at the TDD value.
fn escalate_definitive_signal(mut snapshot: ScoreSnapshot, signal: Signal) -> ScoreSnapshot {
    if signal == Signal::WatchdogKillAttempt && snapshot.severity != Severity::Critical {
        snapshot.severity = Severity::Critical;
    }
    snapshot
}

/// `true` when the event touches a canary file (current or previous name).
fn is_canary_event(event: &FileEvent) -> bool {
    canary::is_canary_path(&event.path)
        || event
            .old_path
            .as_deref()
            .is_some_and(canary::is_canary_path)
}

/// SHA-256 of a file, read in bounded chunks (never the whole file at once).
pub fn sha256_file(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};

    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    Some(out)
}

/// Name of the fast dump file the responder writes (re-exported for tooling).
pub const FAST_DUMP_NAME: &str = FAST_DUMP_FILE;

/// Reads up to `len` bytes from the start of `path` (best effort; `None` when unreadable).
fn read_header(path: &Path, len: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut buffer = vec![0u8; len];
    let mut filled = 0usize;
    while filled < len {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(_) => return None,
        }
    }
    buffer.truncate(filled);
    Some(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_core::traits::FileAction;
    use blackwall_core::traits::{CallLog, MockNetworkIsolator, MockProcessControl, PlatformCall};
    use blackwall_intel::yara_engine::TEST_MARKER;
    use blackwall_intel::HashIoc;

    use crate::intel::IntelService;

    struct SkipSigned;

    impl FastPathFilter for SkipSigned {
        fn skip_reason(&self, _pid: ProcessId, image: &Path) -> Option<&'static str> {
            if image.file_name().is_some_and(|name| name == "signed.exe") {
                Some("authenticode_signed")
            } else {
                None
            }
        }
    }

    fn canary_event(pid: u32) -> FileEvent {
        FileEvent {
            path: PathBuf::from("sandbox/!00_bw_canary_01.docx"),
            action: FileAction::Modified,
            at_ms: 1_000,
            pid: Some(ProcessId(pid)),
            old_path: None,
        }
    }

    /// Unique quarantine root per test: the responder names folders by
    /// `<epoch_ms>_<pid>`, and tests reuse the same synthetic values.
    fn quarantine_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_runtime_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("quarantine root");
        dir
    }

    fn runtime(
        control: MockProcessControl,
        isolator: MockNetworkIsolator,
    ) -> Runtime<MockProcessControl, MockNetworkIsolator> {
        let config = RuntimeConfig::new(quarantine_root("default"));
        Runtime::new(config, control, isolator, Box::new(NoFastPathFilter))
    }

    #[test]
    fn canary_event_freezes_isolates_and_dumps_without_terminating() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control
            .tree
            .borrow_mut()
            .push(ProcessInfo::root(4242, "sandbox/sim.exe", 1));
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);

        let verdict = runtime.on_file_event(&canary_event(4242), 1_000);
        let EventVerdict::Frozen(outcome) = verdict else {
            panic!("expected a freeze, got {verdict:?}");
        };

        assert!(outcome.alert.frozen);
        assert_eq!(outcome.alert.pid, 4242);
        assert_eq!(outcome.alert.score, 100);
        assert!(outcome.response.fully_frozen);
        assert_eq!(outcome.latency_ms, 0);
        // A mock suspends instantly, so the freeze window is 0 ms as well; what matters is that
        // it is a separate number taken from the responder rather than the whole pipeline.
        assert_eq!(
            outcome.freeze_latency_ms,
            outcome.response.timings.freeze_latency_ms
        );
        assert_eq!(outcome.detect_to_respond_ms, 0);
        assert!(outcome.artifacts.is_some(), "artifacts must be written");

        let calls = log.calls();
        assert_eq!(
            calls,
            vec![
                PlatformCall::Suspend(ProcessId(4242)),
                PlatformCall::BlockProcess(ProcessId(4242)),
                PlatformCall::Dump(ProcessId(4242)),
            ]
        );
        assert!(!calls
            .iter()
            .any(|call| matches!(call, PlatformCall::Terminate(_))));

        assert_eq!(runtime.frozen_records().len(), 1);
        assert_eq!(runtime.alerts().len(), 1);
    }

    #[test]
    fn the_installer_is_not_frozen_while_our_own_upgrade_runs() {
        // The MSI stops the service it is replacing, which is the shape of an attack: a fresh
        // process touches files while BlackWall dies. The upgrade hand-off is what tells the
        // two apart, and this is the test that keeps that true.
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.tree.borrow_mut().push(ProcessInfo::root(
            9001,
            r"C:\Windows\System32\msiexec.exe",
            1,
        ));
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime_without_marker = runtime(control, isolator);

        let dir = quarantine_root("upgrade_window");
        let marker = dir.join(blackwall_core::upgrade::HANDOFF_FILE);
        let handoff = blackwall_core::upgrade::UpgradeHandoff::preparing(
            "0.1.0",
            "0.2.0",
            Path::new("C:/ProgramData/BlackWall/Staging/app/0.2.0/BlackWall.msi"),
            &"ab".repeat(32),
            1_000,
        )
        .with_launcher_pid(9001);
        handoff.write(&marker).expect("hand-off marker");

        // Without the marker the installer is just another suspect.
        assert!(
            matches!(
                runtime_without_marker.on_file_event(&canary_event(9001), 1_000),
                EventVerdict::Frozen(_)
            ),
            "an unrelated msiexec must still be frozen"
        );

        // With it, the same event is explained.
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.tree.borrow_mut().push(ProcessInfo::root(
            9001,
            r"C:\Windows\System32\msiexec.exe",
            1,
        ));
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);
        runtime.set_upgrade_marker(&marker);
        assert_eq!(
            runtime.on_file_event(&canary_event(9001), 1_000),
            EventVerdict::Ignored("excluded_upgrade_installer")
        );
        assert!(log.calls().is_empty(), "nothing may be suspended");

        // Past the window the exemption is gone again.
        assert!(matches!(
            runtime.on_file_event(
                &canary_event(9001),
                1_000 + blackwall_core::upgrade::HANDOFF_WINDOW_MS + 1
            ),
            EventVerdict::Frozen(_)
        ));
    }

    #[test]
    fn non_canary_and_unattributed_events_are_ignored() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);

        let mut event = canary_event(9);
        event.path = PathBuf::from("sandbox/report.docx");
        assert_eq!(
            runtime.on_file_event(&event, 1),
            EventVerdict::Ignored("not_a_canary")
        );

        let mut event = canary_event(9);
        event.pid = None;
        assert_eq!(
            runtime.on_file_event(&event, 2),
            EventVerdict::Ignored("unattributed")
        );

        assert!(log.calls().is_empty());
        assert_eq!(runtime.ignored_events(), 2);
    }

    #[test]
    fn renamed_canary_is_detected_through_the_old_path() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);

        let event = FileEvent {
            path: PathBuf::from("sandbox/!00_bw_canary_01.docx.locked"),
            action: FileAction::Renamed,
            at_ms: 10,
            pid: Some(ProcessId(11)),
            old_path: Some(PathBuf::from("sandbox/!00_bw_canary_01.docx")),
        };
        assert!(matches!(
            runtime.on_file_event(&event, 11),
            EventVerdict::Frozen(_)
        ));
    }

    #[test]
    fn protected_pids_are_never_suspended() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);

        for pid in [0u32, 4, std::process::id()] {
            assert_eq!(
                runtime.on_file_event(&canary_event(pid), 1),
                EventVerdict::Ignored("protected_process")
            );
        }
        runtime.protect(1234);
        assert_eq!(
            runtime.on_file_event(&canary_event(1234), 2),
            EventVerdict::Ignored("protected_process")
        );
        assert!(log.calls().is_empty());
    }

    #[test]
    fn the_system_the_antivirus_the_sync_client_and_blackwall_itself_are_never_frozen() {
        // Wave 5: a catalog-signed Defender binary looks unsigned to the Authenticode fast
        // path, so the exclusion table is the only thing standing between a quarantined decoy
        // and a suspended anti-virus.
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        {
            let mut tree = control.tree.borrow_mut();
            tree.push(ProcessInfo::root(
                500,
                r"C:\Windows\System32\svchost.exe",
                1,
            ));
            tree.push(ProcessInfo::root(
                501,
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24010.7-0\MsMpEng.exe",
                1,
            ));
            tree.push(ProcessInfo::root(
                502,
                r"C:\Program Files\Microsoft OneDrive\OneDrive.exe",
                1,
            ));
            tree.push(ProcessInfo::root(
                503,
                r"C:\Program Files\BlackWall\blackwall-tray.exe",
                1,
            ));
        }
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);

        // BlackWall's own images are recognised by the folder the service runs from.
        runtime.exclusions =
            ExclusionTable::with_own_dir(std::path::PathBuf::from(r"C:\Program Files\BlackWall"));

        for (pid, reason) in [
            (500u32, "excluded_os_image"),
            (501, "excluded_security_product"),
            (502, "excluded_cloud_sync"),
            (503, "excluded_blackwall_image"),
        ] {
            assert_eq!(
                runtime.on_file_event(&canary_event(pid), 1_000),
                EventVerdict::Ignored(reason),
                "pid {pid}"
            );
        }
        assert!(
            log.calls().is_empty(),
            "nothing may be suspended: {:?}",
            log.calls()
        );
        assert!(runtime.frozen_records().is_empty());
    }

    #[test]
    fn a_payload_dressed_as_a_system_binary_is_still_frozen() {
        // The evasion the table must not hand out: same name, user-writable directory.
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control
            .tree
            .borrow_mut()
            .push(ProcessInfo::root(600, r"C:\Users\Public\svchost.exe", 1));
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);

        assert!(matches!(
            runtime.on_file_event(&canary_event(600), 1_000),
            EventVerdict::Frozen(_)
        ));
    }

    #[test]
    fn an_excluded_process_is_also_ignored_on_a_signal_and_on_a_binary_lookup() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control
            .tree
            .borrow_mut()
            .push(ProcessInfo::root(700, r"C:\Windows\explorer.exe", 1));
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);

        assert_eq!(
            runtime.on_signal(
                ProcessId(700),
                Path::new(r"C:\Windows\explorer.exe"),
                Signal::MassModifyOrExtChange,
                1_000
            ),
            EventVerdict::Ignored("excluded_os_image")
        );
        assert_eq!(
            runtime.on_binary(ProcessId(700), Path::new(r"C:\Windows\explorer.exe"), 1_000),
            IntelVerdict::Ignored("excluded_os_image")
        );
        assert!(log.calls().is_empty());
    }

    #[test]
    fn fast_path_filter_can_veto_a_process() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control
            .tree
            .borrow_mut()
            .push(ProcessInfo::root(77, "tools/signed.exe", 1));
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let config = RuntimeConfig::new(quarantine_root("filter"));
        let mut runtime = Runtime::new(config, control, isolator, Box::new(SkipSigned));

        assert_eq!(
            runtime.on_file_event(&canary_event(77), 1),
            EventVerdict::Ignored("authenticode_signed")
        );
        assert!(log.calls().is_empty());
    }

    #[test]
    fn a_second_event_from_the_same_pid_reports_already_frozen() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);

        assert!(matches!(
            runtime.on_file_event(&canary_event(4242), 1_000),
            EventVerdict::Frozen(_)
        ));
        assert_eq!(
            runtime.on_file_event(&canary_event(4242), 1_100),
            EventVerdict::AlreadyFrozen { pid: 4242 }
        );
        // Only one suspend/isolate/dump sequence was issued.
        assert_eq!(log.calls().len(), 3);
    }

    #[test]
    fn shutting_down_resumes_every_frozen_process() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);

        runtime.on_file_event(&canary_event(4242), 1_000);
        let resumed = runtime.shutdown();

        assert_eq!(resumed, vec![4242]);
        let calls = log.calls();
        assert_eq!(
            &calls[calls.len() - 2..],
            &[
                PlatformCall::Resume(ProcessId(4242)),
                PlatformCall::UnblockProcess(ProcessId(4242)),
            ]
        );
    }

    #[test]
    fn status_snapshot_lists_frozen_processes() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);

        runtime.on_file_event(&canary_event(4242), 1_000);
        let status = runtime.status_snapshot(
            "0.1.0",
            3,
            &[PathBuf::from("C:\\BlackWallSandbox_CI")],
            1_100,
        );

        assert!(status.protected);
        assert_eq!(status.active_alerts, 1);
        assert_eq!(status.frozen_processes.len(), 1);
        assert_eq!(status.frozen_processes[0].pid, 4242);
        assert_eq!(
            status.watched_directories,
            vec!["C:\\BlackWallSandbox_CI".to_string()]
        );
        assert_eq!(
            status.protocol_version,
            blackwall_core::ipc::PROTOCOL_VERSION
        );
    }

    #[test]
    fn sha256_of_a_file_is_the_standard_digest() {
        let dir = std::env::temp_dir().join(format!("bw_runtime_sha_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("abc.bin");
        std::fs::write(&path, b"abc").expect("write");
        assert_eq!(
            sha256_file(&path).expect("digest"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Runtime whose suspect (`pid`) has a real image file, so the allowlist can record
    /// a SHA-256 exactly like it does on Windows.
    fn runtime_with_image(
        pid: u32,
        name: &str,
    ) -> Runtime<MockProcessControl, MockNetworkIsolator> {
        let dir = quarantine_root(name);
        let image = dir.join(format!("sim_{pid}.exe"));
        std::fs::write(&image, b"MZ-blackwall-test-image").expect("image");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log);
        control.set_tree(vec![ProcessInfo::root(pid, image, 1)]);
        let isolator = MockNetworkIsolator::default();
        Runtime::new(
            RuntimeConfig::new(dir),
            control,
            isolator,
            Box::new(NoFastPathFilter),
        )
    }

    #[test]
    fn false_positive_resume_resumes_unblocks_and_allowlists() {
        let mut runtime = runtime_with_image(4242, "fpr");
        let allowlist = Arc::new(AllowlistStore::in_memory());
        runtime.set_allowlist(allowlist.clone());

        let EventVerdict::Frozen(outcome) = runtime.on_file_event(&canary_event(4242), 1_000)
        else {
            panic!("expected a freeze");
        };
        let image = outcome.alert.image_path.clone();

        let action = UserAction::FalsePositiveResume {
            pid: 4242,
            add_to_whitelist: true,
            note: Some("user confirmed".to_string()),
        };
        let result = runtime.dispatch(&action, 2_000);

        assert!(result.accepted, "detail: {}", result.detail);
        assert_eq!(result.action, "false_positive_resume");
        assert_eq!(result.pid, Some(4242));
        assert!(
            result.detail.contains("resume:4242:ok"),
            "{}",
            result.detail
        );
        assert!(
            result.detail.contains("unblock:4242:ok"),
            "{}",
            result.detail
        );
        assert!(result.detail.contains("allowlist:1"), "{}", result.detail);

        // The process is running again and the tray no longer lists it.
        assert!(runtime.frozen_records().is_empty());
        assert!(
            runtime.control().suspended_pids().is_empty(),
            "the process must be resumed"
        );
        assert_eq!(runtime.isolator().isolation_state(), IsolationState::Normal);

        // The allowlist remembers the executable and its hash for the audit trail.
        assert!(allowlist.contains(Path::new(&image)));
        let entry = &allowlist.entries()[0];
        assert_eq!(entry.note.as_deref(), Some("user confirmed"));
        assert_eq!(entry.sha256.as_deref().map(str::len), Some(64));

        let status = runtime.status_snapshot("0.1.0", 1, &[], 3_000);
        assert!(status.frozen_processes.is_empty());
        assert_eq!(status.active_alerts, 0, "the alert was handled");
    }

    #[test]
    fn false_positive_resume_without_whitelisting_leaves_the_allowlist_empty() {
        let mut runtime = runtime_with_image(77, "fpr_nowl");
        let allowlist = Arc::new(AllowlistStore::in_memory());
        runtime.set_allowlist(allowlist.clone());
        runtime.on_file_event(&canary_event(77), 1_000);

        let action = UserAction::FalsePositiveResume {
            pid: 77,
            add_to_whitelist: false,
            note: None,
        };
        let result = runtime.dispatch(&action, 2_000);
        assert!(result.accepted);
        assert!(!result.detail.contains("allowlist:"), "{}", result.detail);
        assert!(allowlist.is_empty());
    }

    #[test]
    fn a_requested_allowlist_entry_that_was_not_written_is_not_reported_as_accepted() {
        let mut runtime = runtime_with_image(4343, "fpr_no_entry");
        runtime.on_file_event(&canary_event(4343), 1_000);
        // A freeze recorded without an image path (the process tree had no name for it).
        runtime.records[0].image_path.clear();

        let action = UserAction::FalsePositiveResume {
            pid: 4343,
            add_to_whitelist: true,
            note: None,
        };
        let result = runtime.dispatch(&action, 2_000);
        assert!(
            result.detail.contains("resume:4343:ok"),
            "{}",
            result.detail
        );
        assert!(
            result.detail.contains("allowlist:skipped(no_image_path)"),
            "{}",
            result.detail
        );
        assert!(!result.accepted, "{}", result.detail);
    }

    #[test]
    fn a_resumed_process_can_be_frozen_again_when_it_is_not_allowlisted() {
        let mut runtime = runtime_with_image(500, "refreeze");
        runtime.on_file_event(&canary_event(500), 1_000);
        let resume = UserAction::FalsePositiveResume {
            pid: 500,
            add_to_whitelist: false,
            note: None,
        };
        assert!(runtime.dispatch(&resume, 2_000).accepted);

        // A new canary event must freeze it again instead of reporting AlreadyFrozen.
        assert!(matches!(
            runtime.on_file_event(&canary_event(500), 3_000),
            EventVerdict::Frozen(_)
        ));
    }

    fn freeze_with_child(name: &str) -> Runtime<MockProcessControl, MockNetworkIsolator> {
        let mut runtime = runtime_with_image(4242, name);
        let root = runtime.control().tree.borrow()[0].clone();
        let mut child = root.clone();
        child.pid = ProcessId(4243);
        child.parent = Some(ProcessId(4242));
        runtime.control().set_tree(vec![root, child]);
        runtime.on_file_event(&canary_event(4242), 1_000);
        assert_eq!(runtime.control().suspended_pids(), vec![4242, 4243]);
        runtime
    }

    #[test]
    fn a_false_positive_resume_also_resumes_the_children_frozen_with_the_root() {
        let mut runtime = freeze_with_child("fpr_tree");
        let result = runtime.dispatch(
            &UserAction::FalsePositiveResume {
                pid: 4242,
                add_to_whitelist: false,
                note: None,
            },
            2_000,
        );
        assert!(
            result.detail.contains("resume:4243:ok"),
            "{}",
            result.detail
        );
        assert!(runtime.control().suspended_pids().is_empty());
    }

    #[test]
    fn terminate_and_shutdown_leave_no_child_suspended() {
        let mut runtime = freeze_with_child("term_tree");
        let result = runtime.dispatch(
            &UserAction::Terminate {
                pid: 4242,
                group_id: Some(4242),
            },
            2_000,
        );
        assert!(
            result.detail.contains("terminate:4243:ok"),
            "{}",
            result.detail
        );
        assert!(runtime.control().suspended_pids().is_empty());

        let mut runtime = freeze_with_child("shutdown_tree");
        let mut resumed = runtime.shutdown();
        resumed.sort_unstable();
        assert_eq!(resumed, vec![4242, 4243]);
        assert!(runtime.control().suspended_pids().is_empty());
    }

    #[test]
    fn terminate_only_happens_on_the_explicit_action() {
        let mut runtime = runtime_with_image(909, "terminate");
        runtime.on_file_event(&canary_event(909), 1_000);

        let action = UserAction::Terminate {
            pid: 909,
            group_id: Some(909),
        };
        let result = runtime.dispatch(&action, 2_000);

        assert!(result.accepted, "detail: {}", result.detail);
        assert_eq!(result.action, "terminate");
        assert!(
            result.detail.contains("terminate:909:ok"),
            "{}",
            result.detail
        );
        assert!(runtime.frozen_records().is_empty());
        assert!(
            !runtime.control().suspended_pids().contains(&909),
            "a terminated process is no longer suspended"
        );
        // The WFP block of a terminated image is lifted as well.
        assert_eq!(runtime.isolator().isolation_state(), IsolationState::Normal);
    }

    #[test]
    fn host_isolation_and_unisolation_are_recorded_in_status() {
        let mut runtime = runtime_with_image(11, "host");

        let isolate = runtime.dispatch(&UserAction::HostIsolate { reason: None }, 1_000);
        assert!(isolate.accepted, "detail: {}", isolate.detail);
        assert_eq!(runtime.actions().len(), 1);
        assert!(
            runtime
                .status_snapshot("0.1.0", 1, &[], 1_100)
                .host_isolated,
            "the tray must see host isolation"
        );

        let unisolate = runtime.dispatch(&UserAction::HostUnisolate, 2_000);
        assert!(unisolate.accepted, "detail: {}", unisolate.detail);
        assert_eq!(unisolate.detail, "host_unisolate:ok");
        assert!(
            !runtime
                .status_snapshot("0.1.0", 1, &[], 2_100)
                .host_isolated
        );
        assert_eq!(runtime.actions().len(), 2);
    }

    #[test]
    fn late_notifications_from_a_terminated_process_are_ignored() {
        // Windows defers directory notifications for open handles, so a burst arrives after
        // the process is terminated. It must not start a second response (KH-019).
        let mut runtime = runtime_with_image(777, "late");
        let verdict = runtime.on_file_event(&canary_event(777), 1_000);
        assert!(matches!(verdict, EventVerdict::Frozen(_)));
        assert_eq!(runtime.frozen_records().len(), 1);

        let terminate = UserAction::Terminate {
            pid: 777,
            group_id: Some(777),
        };
        assert!(runtime.dispatch(&terminate, 2_000).accepted);
        assert!(runtime.frozen_records().is_empty());

        for at in [2_100, 2_110, 2_120] {
            assert_eq!(
                runtime.on_file_event(&canary_event(777), at),
                EventVerdict::AlreadyFrozen { pid: 777 },
                "a dead process must not be frozen again"
            );
        }
        assert!(
            runtime.frozen_records().is_empty(),
            "no phantom records for the terminated pid"
        );
        assert_eq!(runtime.alerts().len(), 1);
    }

    #[test]
    fn a_pid_reused_by_a_different_image_is_detected_again() {
        let mut runtime = runtime_with_image(888, "reuse");
        assert!(matches!(
            runtime.on_file_event(&canary_event(888), 1_000),
            EventVerdict::Frozen(_)
        ));
        let terminate = UserAction::Terminate {
            pid: 888,
            group_id: Some(888),
        };
        assert!(runtime.dispatch(&terminate, 2_000).accepted);

        // The same PID is now a different executable: it must be scored again.
        let dir = std::env::temp_dir().join(format!(
            "bw_runtime_reuse_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let other = dir.join("other.exe");
        std::fs::write(&other, b"MZ-other").expect("image");
        runtime
            .control()
            .set_tree(vec![ProcessInfo::root(888, other.clone(), 9)]);

        let verdict = runtime.on_file_event(&canary_event(888), 3_000);
        let EventVerdict::Frozen(outcome) = verdict else {
            panic!("a recycled pid with a new image must be frozen, got {verdict:?}");
        };
        assert!(
            outcome.alert.image_path.ends_with("other.exe"),
            "{}",
            outcome.alert.image_path
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_failed_suspend_is_attempted_only_once_per_process() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.fail_suspend_for(555);
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);

        assert!(matches!(
            runtime.on_file_event(&canary_event(555), 1_000),
            EventVerdict::Frozen(_)
        ));
        assert_eq!(runtime.alerts().len(), 1, "the detection is still reported");
        // Issue #35: the suspend failed but the WFP block landed, so the process is on record
        // as network-blocked (not frozen) — the user can see it and lift the block.
        assert_eq!(runtime.frozen_records().len(), 1, "the block is on record");
        assert!(!runtime.frozen_records()[0].suspended);
        assert!(
            runtime.control().suspended_pids().is_empty(),
            "nothing is frozen"
        );

        let calls_after_first = log.calls().len();
        assert_eq!(
            runtime.on_file_event(&canary_event(555), 1_100),
            EventVerdict::AlreadyFrozen { pid: 555 }
        );
        assert_eq!(
            log.calls().len(),
            calls_after_first,
            "no second suspend/isolate/dump sequence for a process that is gone"
        );
    }

    /// Runtime with an in-memory intelligence gate attached and a real image file for `pid`.
    fn runtime_with_intel(
        pid: u32,
        name: &str,
        image_bytes: &[u8],
    ) -> (
        Runtime<MockProcessControl, MockNetworkIsolator>,
        Arc<IntelService>,
        PathBuf,
        CallLog,
    ) {
        let dir = quarantine_root(name);
        let image = dir.join(format!("sim_{pid}.exe"));
        std::fs::write(&image, image_bytes).expect("image");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.set_tree(vec![ProcessInfo::root(pid, image.clone(), 1)]);
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir),
            control,
            isolator,
            Box::new(NoFastPathFilter),
        );
        let intel = Arc::new(IntelService::in_memory(0));
        runtime.set_intel(intel.clone());
        (runtime, intel, image, log)
    }

    #[test]
    fn a_clean_binary_costs_zero_database_reads_and_nothing_is_frozen() {
        let (mut runtime, intel, image, log) =
            runtime_with_intel(4242, "intel_clean", b"MZ\x90\x00 a harmless installer");

        let verdict = runtime.on_binary(ProcessId(4242), &image, 1_000);
        let IntelVerdict::Clean(answer) = verdict else {
            panic!("expected a clean verdict, got {verdict:?}");
        };
        assert!(answer.bloom_negative, "the filter must answer alone");
        assert_eq!(answer.db_lookups, 0, "a clean binary must not read SQLite");
        assert_eq!(intel.stats().db_lookups, 0, "no lookup reached the store");
        assert_eq!(intel.stats().bloom_checks, 1);

        assert!(runtime.frozen_records().is_empty());
        assert!(runtime.alerts().is_empty());
        assert!(log.calls().is_empty(), "no OS call for a clean binary");
    }

    #[test]
    fn a_known_ioc_digest_escalates_to_critical_and_runs_the_response() {
        let (mut runtime, intel, image, log) =
            runtime_with_intel(4242, "intel_ioc", b"MZ a known bad sample");

        let sha = sha256_file(&image).expect("digest");
        intel
            .insert_hash(&HashIoc {
                sha256: blackwall_intel::parse_sha256_hex(&sha).expect("hex"),
                family: "LockBit".to_string(),
                source: "local".to_string(),
                confidence: 95,
                first_seen: 1,
                expires_at: None,
            })
            .expect("insert");

        let verdict = runtime.on_binary(ProcessId(4242), &image, 2_000);
        let IntelVerdict::Frozen(outcome) = verdict else {
            panic!("expected a freeze, got {verdict:?}");
        };
        assert!(outcome.alert.frozen);
        assert!(
            outcome.alert.score >= 100,
            "an IOC match is +100, score {}",
            outcome.alert.score
        );
        assert!(
            outcome
                .alert
                .signals
                .iter()
                .any(|hit| hit.code == Signal::ThreatIntelOrYaraMatch.code()),
            "the alert must name the intel signal: {:?}",
            outcome.alert.signals
        );

        assert_eq!(runtime.frozen_records().len(), 1);
        assert_eq!(runtime.alerts().len(), 1);
        assert_eq!(
            log.calls(),
            vec![
                PlatformCall::Suspend(ProcessId(4242)),
                PlatformCall::BlockProcess(ProcessId(4242)),
                PlatformCall::Dump(ProcessId(4242)),
            ],
            "freeze → isolate → dump, never terminate"
        );

        // The incident also landed in SQLite.
        let incidents = intel.recent_incidents(5).expect("recent");
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].pid, 4242);
        assert_eq!(incidents[0].score, outcome.alert.score);
        assert_eq!(incidents[0].action_taken, "FROZEN_DUMPED_ISOLATED");
        assert_eq!(incidents[0].sha256.as_deref(), Some(sha.as_str()));
    }

    #[test]
    fn a_yara_match_on_a_suspicious_process_escalates_without_a_second_event() {
        let marker = format!("MZ .... {TEST_MARKER} ....");
        let (mut runtime, _intel, image, _log) =
            runtime_with_intel(777, "intel_yara", marker.as_bytes());

        // +50: still under the suspicious band, so no lookup happens yet.
        assert_eq!(
            runtime.on_signal(ProcessId(777), &image, Signal::MassModifyOrExtChange, 1_000),
            EventVerdict::Watched {
                pid: 777,
                score: 50
            }
        );
        assert!(runtime.frozen_records().is_empty());

        // +45 -> 95 (suspicious): the deep scan runs, the rule matches, +100 -> critical.
        let verdict = runtime.on_signal(ProcessId(777), &image, Signal::EntropySpike, 1_100);
        let EventVerdict::Frozen(outcome) = verdict else {
            panic!("expected the rule match to freeze the process, got {verdict:?}");
        };
        assert!(outcome.alert.score >= 150, "score {}", outcome.alert.score);
        assert!(outcome
            .alert
            .signals
            .iter()
            .any(|hit| hit.code == Signal::ThreatIntelOrYaraMatch.code()));
        assert_eq!(runtime.frozen_records().len(), 1);
    }

    #[test]
    fn a_suspicious_process_with_a_clean_image_is_not_frozen() {
        let (mut runtime, intel, image, log) =
            runtime_with_intel(778, "intel_suspicious_clean", b"MZ nothing to see");
        assert_eq!(
            runtime.on_signal(ProcessId(778), &image, Signal::MassModifyOrExtChange, 1_000),
            EventVerdict::Watched {
                pid: 778,
                score: 50
            }
        );
        assert_eq!(
            runtime.on_signal(ProcessId(778), &image, Signal::EntropySpike, 1_100),
            EventVerdict::Suspicious {
                pid: 778,
                score: 95
            }
        );
        assert!(runtime.frozen_records().is_empty());
        assert!(
            log.calls().is_empty(),
            "watching must not touch the process"
        );
        assert_eq!(intel.stats().yara_scans, 1, "the deep scan did run");
        assert_eq!(intel.stats().db_lookups, 0, "the digest was unknown");
    }

    #[test]
    fn a_watchdog_kill_attempt_freezes_immediately_at_weight_ninety() {
        let mut runtime = runtime_with_image(6001, "watchdog");

        let verdict = runtime.on_watchdog_kill(
            ProcessId(6001),
            Path::new("watchdogs/blackwall-wd-1.exe"),
            5_000,
        );
        let EventVerdict::Frozen(outcome) = verdict else {
            panic!("a decoy kill attempt must freeze the attacker, got {verdict:?}");
        };
        assert_eq!(outcome.alert.score, 90, "the TDD weight of the signal");
        assert_eq!(outcome.alert.severity, Severity::Critical);
        assert!(outcome.alert.frozen);
        assert!(outcome
            .alert
            .signals
            .iter()
            .any(|hit| hit.code == Signal::WatchdogKillAttempt.code()));
        assert_eq!(runtime.frozen_records().len(), 1);
    }

    #[test]
    fn a_recovery_disable_command_alone_freezes_immediately() {
        // Phase 4 (brief §2): the weight was raised 80 -> 100 so the first recovery-disable
        // command from an untrusted process freezes instead of sitting at Suspicious.
        let mut runtime = runtime_with_image(6002, "vssadmin");
        let verdict = runtime.on_signal(
            ProcessId(6002),
            Path::new(r"C:\Windows\System32\vssadmin.exe"),
            Signal::RecoveryDisableCmd,
            7_000,
        );
        match verdict {
            EventVerdict::Frozen(outcome) => assert_eq!(outcome.alert.score, 100),
            other => panic!("expected Frozen at 100, got {other:?}"),
        }
        assert_eq!(runtime.frozen_records().len(), 1);
    }

    #[test]
    fn without_an_intel_gate_the_binary_path_is_disabled() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let isolator = MockNetworkIsolator::with_log(log);
        let mut runtime = runtime(control, isolator);
        assert_eq!(
            runtime.on_binary(ProcessId(9), Path::new("sandbox/sim.exe"), 1_000),
            IntelVerdict::Ignored("intel_disabled")
        );
        assert!(runtime.intel().is_none());
    }

    #[test]
    fn protected_pids_are_never_evaluated() {
        let (mut runtime, intel, image, _log) =
            runtime_with_intel(0, "intel_protected", b"MZ protected");
        let _ = image;
        assert_eq!(
            runtime.on_binary(ProcessId(0), Path::new("sandbox/sim.exe"), 1_000),
            IntelVerdict::Ignored("protected_process")
        );
        assert_eq!(intel.stats().bloom_checks, 0);
    }

    #[test]
    fn a_resume_for_an_unknown_pid_still_unblocks_and_reports_the_failure() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.fail_resume_for(1);
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = runtime(control, isolator);

        let action = UserAction::FalsePositiveResume {
            pid: 1,
            add_to_whitelist: true,
            note: None,
        };
        let result = runtime.dispatch(&action, 5);
        assert!(!result.accepted, "a failed resume must not look accepted");
        assert!(
            result.detail.contains("resume:1:fail(NtResumeProcess"),
            "{}",
            result.detail
        );
        // The network block is lifted even though the resume failed.
        assert!(result.detail.contains("unblock:1:ok"), "{}", result.detail);
        assert!(
            result.detail.contains("allowlist:skipped(no_image_path)"),
            "{}",
            result.detail
        );
    }

    // ---------------------------------------------------------------- wave 6

    /// Runtime with the service's real fast-path filter over a fresh allowlist.
    fn runtime_with_allowlist(
        image: &Path,
        pid: u32,
        name: &str,
    ) -> (
        Runtime<MockProcessControl, MockNetworkIsolator>,
        Arc<AllowlistStore>,
    ) {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control
            .tree
            .borrow_mut()
            .push(ProcessInfo::root(pid, image.display().to_string(), 1));
        let isolator = MockNetworkIsolator::with_log(log);
        let allowlist = Arc::new(AllowlistStore::in_memory());
        let filter = Box::new(crate::whitelist::ServiceFastPathFilter::new(
            allowlist.clone(),
        ));
        let mut runtime = Runtime::new(
            RuntimeConfig::new(quarantine_root(name)),
            control,
            isolator,
            filter,
        );
        runtime.set_allowlist(allowlist.clone());
        (runtime, allowlist)
    }

    fn unique_image(dir_name: &str, bytes: &[u8]) -> (PathBuf, PathBuf) {
        let dir = quarantine_root(dir_name);
        let image = dir.join("backup-agent.exe");
        std::fs::write(&image, bytes).expect("image");
        (dir, image)
    }

    #[test]
    fn a_swapped_binary_at_an_allowlisted_path_is_frozen() {
        // Wave 6: the user cleared this program; a different binary now sits at the same
        // path. The allowlist must not answer for it, so the ordinary canary path freezes it.
        let (dir, image) = unique_image("allow_swap", b"the agent the user cleared");
        let (mut runtime, allowlist) = runtime_with_allowlist(&image, 4242, "allow_swap_q");
        allowlist
            .add(AllowlistEntry::new(
                image.display().to_string(),
                sha256_file(&image),
                Some("user confirmed".to_string()),
                1,
            ))
            .expect("allowlist");

        assert_eq!(
            runtime.on_file_event(&canary_event(4242), 1_000),
            EventVerdict::Ignored("user_allowlisted")
        );

        std::fs::write(&image, b"a different binary, same path").expect("swap");
        let verdict = runtime.on_file_event(&canary_event(4242), 2_000);
        assert!(
            matches!(verdict, EventVerdict::Frozen(_)),
            "a swapped binary must be frozen, got {verdict:?}"
        );
        assert_eq!(allowlist.mismatch_count(), 1);
        assert!(allowlist.take_mismatch_notice().is_some());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_swapped_binary_incident_explains_the_allowlist_mismatch() {
        // Wave 7: the freeze is right, but a user who cleared this program needs the reason in
        // the incident — the banner reads `incident.json`, and "frozen for no stated reason"
        // after "I allowed this" is the report that erodes trust in the tool.
        let (dir, image) = unique_image("allow_reason", b"the agent the user cleared");
        let (mut runtime, allowlist) = runtime_with_allowlist(&image, 4244, "allow_reason_q");
        let expected = sha256_file(&image).expect("digest");
        allowlist
            .add(AllowlistEntry::new(
                image.display().to_string(),
                Some(expected.clone()),
                Some("user confirmed".to_string()),
                1,
            ))
            .expect("allowlist");

        std::fs::write(&image, b"a different binary, same path").expect("swap");
        let verdict = runtime.on_file_event(&canary_event(4244), 2_000);
        let EventVerdict::Frozen(outcome) = verdict else {
            panic!("expected a freeze, got {verdict:?}");
        };
        let artifacts = outcome.artifacts.expect("the incident was written");
        let text = std::fs::read_to_string(&artifacts.incident_path).expect("incident");
        let document: serde_json::Value = serde_json::from_str(&text).expect("json");

        let section = document.get("allowlist").expect("allowlist section");
        assert_eq!(section["status"], "hash_mismatch");
        assert_eq!(
            section["image_path"].as_str(),
            Some(image.display().to_string().as_str())
        );
        assert_eq!(section["expected_sha256"].as_str(), Some(expected.as_str()));
        assert_ne!(
            section["actual_sha256"].as_str(),
            Some(expected.as_str()),
            "the file that is there now is a different one"
        );
        let note = section["note"].as_str().unwrap_or_default();
        assert!(note.contains("허용 목록"), "{note}");
        assert!(note.contains("바뀌어 차단"), "{note}");
        assert!(
            note.contains("재개하지 말고"),
            "an unsigned change does not lead with \"it was probably an update\": {note}"
        );

        // Wave 9: the evidence and both branches travel with the incident, so the banner and
        // the support bundle can explain the freeze without a second lookup.
        assert_eq!(section["approved_at_ms"].as_u64(), Some(1));
        assert!(section["approval_age_days"].is_u64(), "{section}");
        assert_eq!(section["likely_update"], serde_json::json!(false));
        assert_eq!(
            section["signature"].as_str(),
            Some(if crate::whitelist::available() {
                "unsigned"
            } else {
                "unavailable"
            })
        );
        let evidence = section["evidence"].as_array().expect("evidence");
        assert!(
            evidence
                .iter()
                .any(|line| line.as_str().unwrap_or("").contains("승인")),
            "{evidence:?}"
        );
        let if_update = section["if_update"].as_array().expect("if_update");
        assert!(
            if_update
                .iter()
                .any(|line| line.as_str().unwrap_or("").contains("[오탐: 재개]")),
            "the update branch names the action: {if_update:?}"
        );
        let if_not_update = section["if_not_update"].as_array().expect("if_not_update");
        assert!(
            if_not_update
                .iter()
                .any(|line| line.as_str().unwrap_or("").contains("--allowlist-remove")),
            "the other branch names the safe removal: {if_not_update:?}"
        );
        assert!(
            if_not_update
                .iter()
                .any(|line| line.as_str().unwrap_or("").contains("--support-bundle")),
            "and how to keep the record: {if_not_update:?}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_incident_without_an_allowlist_decision_carries_no_section() {
        let (dir, image) = unique_image("no_reason", b"a program nobody cleared");
        let (mut runtime, _allowlist) = runtime_with_allowlist(&image, 4245, "no_reason_q");

        let verdict = runtime.on_file_event(&canary_event(4245), 1_000);
        let EventVerdict::Frozen(outcome) = verdict else {
            panic!("expected a freeze, got {verdict:?}");
        };
        let artifacts = outcome.artifacts.expect("the incident was written");
        let text = std::fs::read_to_string(&artifacts.incident_path).expect("incident");
        let document: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert!(
            document.get("allowlist").is_none(),
            "an ordinary detection has nothing to explain: {document}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_allowlisted_path_with_the_same_binary_stays_quiet() {
        let (dir, image) = unique_image("allow_same", b"unchanged bytes");
        let (mut runtime, allowlist) = runtime_with_allowlist(&image, 4243, "allow_same_q");
        allowlist
            .add(AllowlistEntry::new(
                image.display().to_string(),
                sha256_file(&image),
                None,
                1,
            ))
            .expect("allowlist");

        for now in 1_000..1_005 {
            assert_eq!(
                runtime.on_file_event(&canary_event(4243), now),
                EventVerdict::Ignored("user_allowlisted")
            );
        }
        assert_eq!(allowlist.mismatch_count(), 0);
        assert!(runtime.frozen_records().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_pid_decision_expires_so_a_recycled_pid_is_a_new_suspect() {
        let (dir, image) = unique_image("pid_ttl", b"bytes");
        let (mut runtime, _allowlist) = runtime_with_allowlist(&image, 4343, "pid_ttl_q");

        assert!(matches!(
            runtime.on_file_event(&canary_event(4343), 1_000),
            EventVerdict::Frozen(_)
        ));
        assert_eq!(
            runtime.on_file_event(&canary_event(4343), 2_000),
            EventVerdict::AlreadyFrozen { pid: 4343 },
            "the notification burst of the same process is still answered"
        );

        // Ten minutes later the PID may belong to another program: the stale decision is
        // swept, so the same image at the same path is frozen again.
        let later = 1_000 + HANDLED_TTL_MS + 1;
        assert!(matches!(
            runtime.on_file_event(&canary_event(4343), later),
            EventVerdict::Frozen(_)
        ));
        assert_eq!(runtime.state_stats().handled_pids, 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn every_runtime_collection_is_bounded_by_its_cap() {
        let mut config = RuntimeConfig::new(quarantine_root("caps"));
        config.max_handled_pids = 2;
        config.max_frozen_records = 2;
        config.max_alerts = 2;
        config.max_actions = 1;
        // PIDs that cannot be this process's own: the runtime always protects `0`,
        // `MIN_PROTECTED_PID` and `std::process::id()`, and inside a container the test
        // binary itself can be a two-digit PID (which made a fixed 11..=15 range flaky).
        let first = std::process::id().max(1_000) + 1_000;
        let pids = first..first + 5;

        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        for pid in pids.clone() {
            control.tree.borrow_mut().push(ProcessInfo::root(
                pid,
                format!("sandbox/sim{pid}.exe"),
                1,
            ));
        }
        let isolator = MockNetworkIsolator::with_log(log);
        let mut runtime = Runtime::new(config, control, isolator, Box::new(NoFastPathFilter));

        for pid in pids.clone() {
            let verdict = runtime.on_file_event(&canary_event(pid), u64::from(pid));
            assert!(
                matches!(verdict, EventVerdict::Frozen(_)),
                "pid {pid}: {verdict:?}"
            );
        }
        let stats = runtime.state_stats();
        assert!(stats.handled_pids <= 2, "{stats:?}");
        assert!(stats.frozen_records <= 2, "{stats:?}");
        assert!(stats.alerts <= 2, "{stats:?}");
        assert!(stats.evicted_handled >= 3, "{stats:?}");
        assert!(stats.evicted_records >= 3, "{stats:?}");
        assert!(stats.evicted_alerts >= 3, "{stats:?}");
        assert_eq!(
            stats.pending_alerts, 5,
            "every alert still awaits an answer"
        );

        // Two user decisions, one audit slot: the trail stays bounded too.
        for pid in first..first + 2 {
            runtime.dispatch(
                &UserAction::FalsePositiveResume {
                    pid,
                    add_to_whitelist: false,
                    note: None,
                },
                10,
            );
        }
        let stats = runtime.state_stats();
        assert!(stats.actions <= 1, "{stats:?}");
        assert_eq!(stats.evicted_actions, 1, "{stats:?}");
        assert_eq!(
            stats.pending_alerts, 3,
            "answering an old alert still decrements the unanswered count"
        );
    }

    #[test]
    fn a_ten_thousand_event_burst_leaves_bounded_state() {
        // The scenario from the brief: an archive extraction or a `cargo build` drops 10,000
        // file events in a few seconds. None of them is a canary, and each comes from a
        // different short-lived PID; the scorer map is the only state that grows, and it
        // must stop at its cap.
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let isolator = MockNetworkIsolator::with_log(log);
        let mut runtime = runtime(control, isolator);

        let image = Path::new("sandbox/build-tool.exe");
        for pid in 1..=10_000u32 {
            let _ = runtime.on_signal(ProcessId(pid), image, Signal::EntropySpike, u64::from(pid));
        }

        let stats = runtime.state_stats();
        assert!(
            stats.tracked_processes <= blackwall_core::scorer::MAX_TRACKED_PROCESSES,
            "{stats:?}"
        );
        assert_eq!(stats.handled_pids, 0, "no freeze happened, so no decisions");
        assert_eq!(stats.frozen_records, 0);

        // One housekeeping pass after the window empties the map: long uptime is flat.
        let stats = runtime.prune_stale(10_000 + blackwall_core::scorer::WINDOW_MS + 1);
        assert_eq!(stats.tracked_processes, 0, "{stats:?}");
    }

    // --------------------------------------------- weak signals (hardening wave 8)

    /// A runtime whose only suspect is an unsigned program in a temp folder.
    fn runtime_with_weak_signal_image(
        pid: u32,
        name: &str,
    ) -> (
        Runtime<MockProcessControl, MockNetworkIsolator>,
        PathBuf,
        CallLog,
    ) {
        let dir = quarantine_root(name);
        let image = dir.join(format!("archiver_{pid}.exe"));
        std::fs::write(&image, b"MZ-blackwall-weak-signal").expect("image");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.set_tree(vec![ProcessInfo::root(pid, image.clone(), 1)]);
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let runtime = Runtime::new(
            RuntimeConfig::new(dir),
            control,
            isolator,
            Box::new(NoFastPathFilter),
        );
        (runtime, image, log)
    }

    #[test]
    fn saving_archives_is_never_evidence_of_ransomware() {
        let (mut runtime, image, log) = runtime_with_weak_signal_image(700, "zip_saves");
        let written = Path::new(r"C:\Users\me\Documents");

        let names = ["a.zip", "b.7z", "c.gz", "d.zst", "e.docx", "f.mp4", "g.pdf"];
        for (index, name) in names.iter().enumerate() {
            let path = written.join(format!("{index}_{name}"));
            let verdict = runtime.on_entropy_write(
                ProcessId(700),
                &image,
                &path,
                false,
                1_000 + index as u64 * 100,
            );
            assert_eq!(
                verdict,
                EventVerdict::Ignored("benign_container"),
                "{name} must not be scored"
            );
        }

        assert!(
            log.calls().is_empty(),
            "nothing may be suspended: {:?}",
            log.calls()
        );
        assert!(runtime.frozen_records().is_empty());
        assert_eq!(runtime.score(700, 2_000), 0, "no points at all");
    }

    #[test]
    fn unknown_extension_writes_score_once_per_window_and_never_reach_critical() {
        let (mut runtime, image, log) = runtime_with_weak_signal_image(701, "unknown_writes");
        let written = Path::new(r"C:\Users\me\Documents");

        let first =
            runtime.on_entropy_write(ProcessId(701), &image, &written.join("a.bin"), false, 1_000);
        assert_eq!(
            first,
            EventVerdict::Watched {
                pid: 701,
                score: 45
            }
        );

        for (index, at) in [1_100u64, 1_200, 1_300, 1_400].iter().enumerate() {
            assert_eq!(
                runtime.on_entropy_write(
                    ProcessId(701),
                    &image,
                    &written.join(format!("{index}.bin")),
                    false,
                    *at,
                ),
                EventVerdict::Ignored("already_counted_this_window"),
                "one window scores one write"
            );
        }
        assert_eq!(runtime.score(701, 1_500), 45);
        assert!(runtime.frozen_records().is_empty());
        assert!(log.calls().is_empty());

        // The next window may score once more: 45 again, never 90 inside one window.
        let next = runtime.on_entropy_write(
            ProcessId(701),
            &image,
            &written.join("later.bin"),
            false,
            1_000 + blackwall_core::high_entropy::WINDOW_MS + 1,
        );
        assert_eq!(
            next,
            EventVerdict::Watched {
                pid: 701,
                score: 45
            }
        );
        assert!(runtime.frozen_records().is_empty(), "45 is not a freeze");
    }

    #[test]
    fn a_rename_burst_alone_never_reaches_the_critical_threshold() {
        let (mut runtime, _image, log) = runtime_with_weak_signal_image(702, "rename_burst");
        let mut burst_verdict = None;
        for index in 0..blackwall_core::high_entropy::RENAME_BURST_MIN {
            let event = FileEvent {
                path: PathBuf::from(format!("sandbox/report{index}.docx.locked")),
                action: FileAction::Renamed,
                at_ms: 1_000 + u64::from(index),
                pid: Some(ProcessId(702)),
                old_path: Some(PathBuf::from(format!("sandbox/report{index}.docx"))),
            };
            if let Some(verdict) = runtime.note_file_activity(&event, 1_000 + u64::from(index)) {
                burst_verdict = Some(verdict);
            }
        }
        assert_eq!(
            burst_verdict,
            Some(EventVerdict::Watched {
                pid: 702,
                score: 50
            }),
            "the burst is scored once, as a weak signal"
        );

        // A second burst in the same window scores nothing.
        for index in 0..blackwall_core::high_entropy::RENAME_BURST_MIN {
            let event = FileEvent {
                path: PathBuf::from(format!("sandbox/again{index}.docx.locked")),
                action: FileAction::Renamed,
                at_ms: 2_000 + u64::from(index),
                pid: Some(ProcessId(702)),
                old_path: Some(PathBuf::from(format!("sandbox/again{index}.docx"))),
            };
            assert!(
                runtime
                    .note_file_activity(&event, 2_000 + u64::from(index))
                    .is_none(),
                "one window records one burst"
            );
        }

        // A burst in the next window is 50 again: the previous one has left the window.
        for index in 0..blackwall_core::high_entropy::RENAME_BURST_MIN {
            let at = blackwall_core::high_entropy::WINDOW_MS + 2_000 + u64::from(index);
            let event = FileEvent {
                path: PathBuf::from(format!("sandbox/later{index}.docx.locked")),
                action: FileAction::Renamed,
                at_ms: at,
                pid: Some(ProcessId(702)),
                old_path: Some(PathBuf::from(format!("sandbox/later{index}.docx"))),
            };
            let verdict = runtime.note_file_activity(&event, at);
            if index + 1 == blackwall_core::high_entropy::RENAME_BURST_MIN {
                assert_eq!(
                    verdict,
                    Some(EventVerdict::Watched {
                        pid: 702,
                        score: 50
                    })
                );
            }
        }

        assert!(
            runtime.frozen_records().is_empty(),
            "a rename burst alone must never freeze a program: {:?}",
            log.calls()
        );
        assert!(!log
            .calls()
            .iter()
            .any(|call| matches!(call, PlatformCall::Suspend(_))));
    }

    #[test]
    fn a_burst_then_a_canary_records_both_lines_and_the_burst_count() {
        let (mut runtime, _image, _log) = runtime_with_weak_signal_image(703, "burst_incident");
        for index in 0..blackwall_core::high_entropy::RENAME_BURST_MIN {
            let event = FileEvent {
                path: PathBuf::from(format!("sandbox/doc{index}.locked")),
                action: FileAction::Renamed,
                at_ms: 1_000 + u64::from(index),
                pid: Some(ProcessId(703)),
                old_path: Some(PathBuf::from(format!("sandbox/doc{index}.docx"))),
            };
            runtime.note_file_activity(&event, 1_000 + u64::from(index));
        }

        let verdict = runtime.on_file_event(&canary_event(703), 1_500);
        let EventVerdict::Frozen(outcome) = verdict else {
            panic!("the canary must freeze, got {verdict:?}");
        };
        assert_eq!(outcome.alert.score, 150, "50 from the burst plus 100");

        let document = std::fs::read_to_string(
            outcome
                .artifacts
                .as_ref()
                .expect("artifacts")
                .incident_path
                .clone(),
        )
        .expect("incident.json");
        let document: serde_json::Value = serde_json::from_str(&document).expect("json");
        let breakdown = &document["score_breakdown"];
        assert_eq!(breakdown["total"], 150);
        assert_eq!(breakdown["decisive"][0], "canary_modify");
        assert_eq!(breakdown["facts"]["trigger"], "canary_file");
        assert_eq!(
            breakdown["facts"]["rename_burst"],
            blackwall_core::high_entropy::RENAME_BURST_MIN
        );
        assert_eq!(breakdown["facts"]["mass_modify"], true);
        assert!(
            breakdown["note"]
                .as_str()
                .unwrap_or_default()
                .contains("대량 변경/확장자 변조 +50"),
            "{breakdown}"
        );
    }

    #[test]
    fn the_incident_says_which_file_signature_and_allowlist_decided() {
        let mut runtime = runtime_with_image(4242, "why");
        let verdict = runtime.on_file_event(&canary_event(4242), 1_000);
        let EventVerdict::Frozen(outcome) = verdict else {
            panic!("expected a freeze");
        };

        let text = std::fs::read_to_string(
            outcome
                .artifacts
                .as_ref()
                .expect("artifacts")
                .incident_path
                .clone(),
        )
        .expect("incident.json");
        let document: serde_json::Value = serde_json::from_str(&text).expect("json");
        let breakdown = &document["score_breakdown"];

        assert_eq!(breakdown["critical_threshold"], 100);
        assert_eq!(breakdown["facts"]["canary_hit"], true);
        assert!(
            breakdown["facts"]["canary_path"]
                .as_str()
                .unwrap_or_default()
                .ends_with("!00_bw_canary_01.docx"),
            "{breakdown}"
        );
        // Linux has no WinVerifyTrust and answers `unknown`; the Windows runner can ask and
        // answers `unsigned` for a test image with no signature. Both are honest — what must
        // never happen is `signed`, which would mean a freeze that the fast path allowed
        // (KH-050: assert the decision, not the platform's vocabulary).
        let authenticode = breakdown["facts"]["authenticode"]
            .as_str()
            .unwrap_or_default();
        assert!(
            authenticode == "unknown" || authenticode == "unsigned",
            "{breakdown}"
        );
        assert_eq!(breakdown["facts"]["exclusion"], "not_excluded");
        assert_eq!(breakdown["facts"]["allowlist"], "not_listed");
        assert_eq!(breakdown["lines"][0]["weight"], 100);
        assert_eq!(breakdown["lines"][0]["occurrences"], 1);
        // The sentence uses the same platform vocabulary: `인증서 없음` where the signature
        // could be checked, `서명 확인 불가` where it could not.
        let note = breakdown["note"].as_str().unwrap_or_default();
        assert!(
            note.contains("인증서 없음") || note.contains("서명 확인 불가"),
            "{breakdown}"
        );
        assert!(note.contains("제외 목록"), "{breakdown}");
    }
    // ---------------------------------------------------------------- wave 19

    #[test]
    fn a_frozen_process_without_a_dump_still_gets_an_incident() {
        // Wave 19: the freeze is the event that must be on the record. A dump can fail while
        // the process really is suspended (a protected process, one killed by another product,
        // a full disk), and before this wave that failure took `incident.json` with it — the
        // dashboard listed nothing and the support bundle had no folder to show.
        let (dir, image) = unique_image("dump_fail", b"MZ frozen without a dump");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control
            .tree
            .borrow_mut()
            .push(ProcessInfo::root(4246, image.display().to_string(), 1));
        control.fail_dump_for(4246);
        let isolator = MockNetworkIsolator::with_log(log);
        let allowlist = Arc::new(AllowlistStore::in_memory());
        let filter = Box::new(crate::whitelist::ServiceFastPathFilter::new(
            allowlist.clone(),
        ));
        let mut runtime = Runtime::new(
            RuntimeConfig::new(quarantine_root("dump_fail_q")),
            control,
            isolator,
            filter,
        );
        runtime.set_allowlist(allowlist);

        let verdict = runtime.on_file_event(&canary_event(4246), 2_000);
        let EventVerdict::Frozen(outcome) = verdict else {
            panic!("expected a freeze, got {verdict:?}");
        };
        assert!(outcome.response.fully_frozen, "the process is suspended");
        assert!(
            outcome.response.dump.is_none(),
            "and its memory was not read"
        );

        let artifacts = outcome
            .artifacts
            .expect("the freeze is recorded even when the dump failed");
        let text = std::fs::read_to_string(&artifacts.incident_path).expect("incident");
        let document: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(document["frozen"], serde_json::json!(true));
        assert!(
            document["dump"].is_null(),
            "no dump is claimed: {}",
            document["dump"]
        );
        let errors = document["errors"].as_array().expect("errors");
        assert!(
            errors
                .iter()
                .any(|line| line.as_str().unwrap_or("").contains("no longer readable")),
            "the reason travels with the incident: {errors:?}"
        );
        let steps = document["response_steps"].as_array().expect("steps");
        assert!(
            steps
                .iter()
                .any(|step| step.as_str().unwrap_or("").contains("failed:dump")),
            "the step list names the failed dump: {steps:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_shared_lineage_group_sums_split_worker_signals_into_one_critical_score() {
        let dir = quarantine_root("lineage_group");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let root_image = dir.join("python.exe");
        let worker_image = PathBuf::from(r"C:\Windows\System32\cmd.exe");
        let mut root = ProcessInfo::root(500, root_image, 1);
        root.parent = Some(ProcessId(400));
        let mut worker = ProcessInfo::root(501, worker_image, 2);
        worker.parent = Some(ProcessId(500));
        control.set_tree(vec![root, worker]);
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            MockNetworkIsolator::with_log(log),
            Box::new(NoFastPathFilter),
        );
        runtime.set_system_root(r"C:\Windows");
        // explorer (boundary) -> python agent (Attack Root) -> cmd worker
        runtime.note_process(400, 4, 100, Some(Path::new(r"C:\Windows\explorer.exe")), 0);
        runtime.note_process(500, 400, 200, Some(Path::new(r"C:\Users\me\python.exe")), 0);
        runtime.note_process(
            501,
            500,
            300,
            Some(Path::new(r"C:\Windows\System32\cmd.exe")),
            0,
        );
        assert_eq!(runtime.group_for(501).as_u64(), 500);
        assert_eq!(runtime.group_for(500).as_u64(), 500);

        // +50 on the parent and +50 on the worker: neither is Critical alone (50 < 60/100),
        // but the shared Attack Root group reaches 100 and freezes as one score.
        let first = runtime.on_signal(
            ProcessId(500),
            Path::new(r"C:\Users\me\python.exe"),
            Signal::MassModifyOrExtChange,
            1_000,
        );
        assert_eq!(
            first,
            EventVerdict::Watched {
                pid: 500,
                score: 50
            }
        );
        let second = runtime.on_signal(
            ProcessId(501),
            Path::new(r"C:\Windows\System32\cmd.exe"),
            Signal::MassModifyOrExtChange,
            1_100,
        );
        match second {
            EventVerdict::Frozen(outcome) => {
                assert_eq!(outcome.alert.group_id, 500);
                assert_eq!(outcome.alert.score, 100);
                assert!(outcome.response.fully_frozen);
                // The tree root (the Attack Root) is suspended first, the worker after.
                let suspended: Vec<u32> = outcome.response.suspended_pids();
                assert_eq!(suspended, vec![500, 501]);
            }
            other => panic!("expected the group total to freeze, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_incident_carries_frozen_lineage_and_the_spawn_broker_flag() {
        let dir = quarantine_root("lineage_incident");
        let control = MockProcessControl::with_log(CallLog::new());
        let root_image = PathBuf::from(r"C:\Windows\System32\cmd.exe");
        let worker_image = dir.join("payload.exe");
        std::fs::write(&worker_image, b"MZ-lineage-worker").expect("image");
        let mut root = ProcessInfo::root(810, root_image, 11);
        root.parent = Some(ProcessId(800));
        let mut worker = ProcessInfo::root(811, worker_image.clone(), 12);
        worker.parent = Some(ProcessId(810));
        control.set_tree(vec![root, worker]);
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            MockNetworkIsolator::default(),
            Box::new(NoFastPathFilter),
        );
        runtime.set_system_root(r"C:\Windows");
        runtime.note_process(
            800,
            4,
            100,
            Some(Path::new(r"C:\Windows\System32\WmiPrvSE.exe")),
            0,
        );
        runtime.note_process(
            810,
            800,
            200,
            Some(Path::new(r"C:\Windows\System32\cmd.exe")),
            0,
        );
        runtime.note_process(811, 810, 300, Some(&worker_image), 0);

        let event = FileEvent {
            path: PathBuf::from(r"C:\Docs\!00_bw_canary_01.docx"),
            action: FileAction::Modified,
            at_ms: 5_000,
            pid: Some(ProcessId(811)),
            old_path: None,
        };
        let EventVerdict::Frozen(outcome) = runtime.on_file_event(&event, 5_000) else {
            panic!("expected the canary write to freeze the tree");
        };
        let artifacts = outcome.artifacts.expect("incident written");
        let document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&artifacts.incident_path).expect("incident"))
                .expect("json");

        // Backward compatible single-PID fields still describe the primary offender.
        assert_eq!(document["pid"], serde_json::json!(811));
        assert_eq!(document["group_id"], serde_json::json!(810));
        assert_eq!(document["spawn_broker_boundary"], serde_json::json!(true));
        let lineage = document["frozen_lineage"]
            .as_array()
            .expect("frozen_lineage");
        assert_eq!(lineage.len(), 2);
        assert_eq!(lineage[0]["pid"], serde_json::json!(810));
        assert_eq!(lineage[0]["role"], serde_json::json!("attack_root"));
        assert_eq!(lineage[0]["ppid"], serde_json::json!(800));
        assert_eq!(lineage[1]["pid"], serde_json::json!(811));
        assert_eq!(lineage[1]["role"], serde_json::json!("primary_offender"));
        assert_eq!(lineage[1]["ppid"], serde_json::json!(810));
        assert!(lineage[1]["sha256"].is_string());
        std::fs::remove_dir_all(&dir).ok();
    }

    struct FakeSockets {
        endpoints: HashMap<u32, Vec<blackwall_core::exfil::SocketEndpoint>>,
        disconnected: Arc<std::sync::Mutex<Vec<u32>>>,
    }

    impl blackwall_core::exfil::SocketInspector for FakeSockets {
        fn active_remote(&self, pid: u32) -> Vec<blackwall_core::exfil::SocketEndpoint> {
            self.endpoints.get(&pid).cloned().unwrap_or_default()
        }

        fn disconnect_external(&self, pid: u32) -> usize {
            self.disconnected.lock().expect("lock").push(pid);
            1
        }
    }

    fn endpoint(pid: u32, ip: &str, port: u16) -> blackwall_core::exfil::SocketEndpoint {
        blackwall_core::exfil::SocketEndpoint {
            pid,
            remote: ip.parse().expect("ip"),
            remote_port: port,
            active_outbound: true,
        }
    }

    #[test]
    fn mass_unique_read_alone_stays_normal_and_never_freezes_developer_tools() {
        let dir = quarantine_root("exfil_alone");
        let control = MockProcessControl::with_log(CallLog::new());
        let image = dir.join("cargo.exe");
        std::fs::write(&image, b"MZ-dev-tool").expect("image");
        control.set_tree(vec![ProcessInfo::root(900, image.clone(), 1)]);
        let isolator = MockNetworkIsolator::default();
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            isolator,
            Box::new(NoFastPathFilter),
        );
        runtime.set_protected_roots(vec![dir.clone()]);
        let mut last = None;
        for index in 0..200u32 {
            if let Some(verdict) = runtime.note_read_open(
                ProcessId(900),
                &dir.join(format!("src_{index}.rs")),
                1_000 + u64::from(index),
            ) {
                assert!(last.is_none(), "the +45 signal is recorded once per window");
                last = Some(verdict);
            }
        }
        let verdict = last.expect("the 50th file scored MassUniqueRead");
        assert!(
            matches!(
                verdict,
                EventVerdict::Watched {
                    pid: 900,
                    score: 45
                }
            ),
            "{verdict:?}"
        );
        assert_eq!(
            runtime.score(900, 2_000),
            45,
            "capped at one +45 per window"
        );
        assert!(runtime.frozen_records().is_empty(), "no socket, no freeze");
        assert!(runtime.check_exfil_suspects(2_000).is_empty());
        // A read outside the protected roots is not counted at all.
        assert!(runtime
            .note_read_open(ProcessId(900), Path::new(r"C:\Other\secret.txt"), 2_100)
            .is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_reading_parent_plus_a_connected_child_is_exfil_and_is_frozen_as_one_tree() {
        let dir = quarantine_root("exfil_tree");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let parent_image = dir.join("python.exe");
        std::fs::write(&parent_image, b"MZ-parent-agent").expect("parent");
        let child_image = dir.join("curl.exe");
        std::fs::write(&child_image, b"MZ-child-curl").expect("child");
        let mut parent = ProcessInfo::root(500, parent_image, 1);
        parent.parent = Some(ProcessId(400));
        let mut child = ProcessInfo::root(501, child_image.clone(), 2);
        child.parent = Some(ProcessId(500));
        child.group = ProcessGroupId::for_pid(500);
        control.set_tree(vec![parent, child]);
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            isolator,
            Box::new(NoFastPathFilter),
        );
        runtime.set_system_root(r"C:\Windows");
        runtime.set_protected_roots(vec![dir.clone()]);
        runtime.note_process(400, 4, 100, Some(Path::new(r"C:\Windows\explorer.exe")), 0);
        runtime.note_process(500, 400, 200, Some(Path::new(r"C:\Users\me\python.exe")), 0);
        runtime.note_process(501, 500, 300, Some(&child_image), 0);

        let mut child_endpoints = HashMap::new();
        // The child (curl) holds the external session; the parent did the reading.
        child_endpoints.insert(501, vec![endpoint(501, "203.0.113.9", 443)]);
        let disconnected = Arc::new(std::sync::Mutex::new(Vec::new()));
        runtime.set_socket_inspector(Box::new(FakeSockets {
            endpoints: child_endpoints,
            disconnected: disconnected.clone(),
        }));

        let mut last = None;
        // The mini bloom filter is allowed to count a rare hash collision as a duplicate, so
        // the threshold can land one or two files past 50: a real exfiltrator reads 60+.
        for index in 0..64u32 {
            last = runtime.note_read_open(
                ProcessId(500),
                &dir.join(format!("doc_{index}.txt")),
                1_000 + u64::from(index),
            );
            if matches!(last, Some(EventVerdict::Frozen(_))) {
                break;
            }
        }
        let verdict = last.expect("gate 2 fires in the same call");
        match verdict {
            EventVerdict::Frozen(outcome) => {
                assert_eq!(outcome.alert.score, 110, "45 + 65");
                assert_eq!(outcome.alert.group_id, 500);
                assert!(outcome.response.fully_frozen);
            }
            other => panic!("expected a critical exfil freeze, got {other:?}"),
        }
        assert_eq!(*disconnected.lock().expect("lock"), vec![501]);
        let calls = log.calls();
        assert!(
            calls.contains(&blackwall_core::traits::PlatformCall::BlockRemote(
                "203.0.113.9".parse().expect("ip")
            )),
            "the remote IP is blocked: {calls:?}"
        );
        assert!(
            calls.contains(&blackwall_core::traits::PlatformCall::Suspend(ProcessId(
                500
            ))),
            "the whole tree is suspended: {calls:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn loopback_is_not_external_unless_the_ci_port_matches() {
        let dir = quarantine_root("exfil_loopback");
        let control = MockProcessControl::with_log(CallLog::new());
        let image = dir.join("stealer.exe");
        std::fs::write(&image, b"MZ-stealer").expect("image");
        control.set_tree(vec![ProcessInfo::root(700, image, 1)]);
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            MockNetworkIsolator::default(),
            Box::new(NoFastPathFilter),
        );
        runtime.set_protected_roots(vec![dir.clone()]);
        let mut endpoints = HashMap::new();
        endpoints.insert(700, vec![endpoint(700, "127.0.0.1", 9001)]);
        runtime.set_socket_inspector(Box::new(FakeSockets {
            endpoints,
            disconnected: Arc::new(std::sync::Mutex::new(Vec::new())),
        }));
        for index in 0..64u32 {
            runtime.note_read_open(
                ProcessId(700),
                &dir.join(format!("f_{index}.txt")),
                1_000 + u64::from(index),
            );
        }
        assert!(
            runtime.check_exfil_suspects(2_000).is_empty(),
            "production: 127.0.0.1 is never external"
        );
        assert_eq!(runtime.score(700, 2_000), 45, "only MassUniqueRead scored");
        // The CI hook scores exactly that loopback port as external.
        runtime.set_exfil_loopback_port(Some(9001));
        let verdicts = runtime.check_exfil_suspects(2_100);
        assert_eq!(verdicts.len(), 1, "{verdicts:?}");
        assert!(matches!(verdicts[0], EventVerdict::Frozen(_)));
        std::fs::remove_dir_all(&dir).ok();
    }

    fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) as u8
            })
            .collect()
    }

    #[test]
    fn three_header_destructions_freeze_the_writer_while_sqlite_transactions_do_not() {
        let dir = quarantine_root("header_destruction");
        let control = MockProcessControl::with_log(CallLog::new());
        let image = dir.join("enc.exe");
        std::fs::write(&image, b"MZ-intermittent-encryptor").expect("image");
        control.set_tree(vec![ProcessInfo::root(600, image, 1)]);
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            MockNetworkIsolator::default(),
            Box::new(NoFastPathFilter),
        );
        runtime.set_protected_roots(vec![dir.clone()]);

        let mut magics: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut gguf = vec![0u8; 8_192];
        gguf[0..4].copy_from_slice(b"GGUF");
        magics.push(("model.gguf", gguf));
        let mut safe = vec![0u8; 8_192];
        safe[0..8].copy_from_slice(&17u64.to_le_bytes());
        safe[8] = b'{';
        safe[9] = b' ';
        magics.push(("weights.safetensors", safe));
        let mut sqlite = vec![0u8; 8_192];
        sqlite[0..16].copy_from_slice(b"SQLite format 3\0");
        magics.push(("app.sqlite", sqlite));
        let mut zip = vec![0u8; 8_192];
        zip[0..4].copy_from_slice(b"PK\x03\x04");
        magics.push(("archive.zip", zip));

        for (name, bytes) in &magics {
            let path = dir.join(name);
            std::fs::write(&path, bytes).expect("seed");
        }

        // SQLite transaction: magic intact → 0 points even with random-like bytes after it.
        let db = dir.join("app.sqlite");
        assert!(runtime
            .note_file_write_event(ProcessId(600), &db, 1_000)
            .is_none());
        let mut after_tx = vec![0u8; 8_192];
        after_tx[0..16].copy_from_slice(b"SQLite format 3\0");
        after_tx[16..].copy_from_slice(&pseudo_random(5, 8_176));
        after_tx[24] = 0x42; // File Change Counter
        std::fs::write(&db, &after_tx).expect("tx");
        assert!(runtime
            .note_file_write_event(ProcessId(600), &db, 1_100)
            .is_none());
        assert_eq!(runtime.score(600, 1_100), 0);

        // Three other files: first event captures the magic, then the first 4 KiB become
        // random (intermittent encryption) → +45 each, frozen at 135 on the third.
        let mut last = None;
        for (index, name) in ["model.gguf", "weights.safetensors", "archive.zip"]
            .iter()
            .enumerate()
        {
            let path = dir.join(name);
            let now = 2_000 + index as u64 * 100;
            assert!(
                runtime
                    .note_file_write_event(ProcessId(600), &path, now)
                    .is_none(),
                "open records the magic"
            );
            let mut corrupted = std::fs::read(&path).expect("read");
            corrupted[..4_096].copy_from_slice(&pseudo_random(11 + index as u64, 4_096));
            std::fs::write(&path, &corrupted).expect("corrupt");
            last = runtime.note_file_write_event(ProcessId(600), &path, now + 50);
            if index < 2 {
                let score = match last {
                    Some(EventVerdict::Watched { score, .. })
                    | Some(EventVerdict::Suspicious { score, .. }) => score,
                    other => panic!("expected a scored event, got {other:?}"),
                };
                assert_eq!(score, 45 * (index as u32 + 1));
            }
        }
        match last {
            Some(EventVerdict::Frozen(outcome)) => {
                assert_eq!(outcome.alert.score, 135, "3 × 45");
                assert!(
                    outcome
                        .alert
                        .signals
                        .iter()
                        .any(|hit| hit.code == "header_destruction"),
                    "{:?}",
                    outcome.alert.signals
                );
            }
            other => panic!("expected a critical HeaderDestruction freeze, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---------------------------------------------------------------- issue #35

    /// The issue's response shape: the suspend failed (a protected `attack_root`) while the
    /// WFP network block landed. Returns the runtime and its verdict.
    fn runtime_with_failed_suspend(
        pid: u32,
        name: &str,
    ) -> (
        Runtime<MockProcessControl, MockNetworkIsolator>,
        EventVerdict,
    ) {
        let mut runtime = runtime_with_image(pid, name);
        runtime.control().fail_suspend_for(pid);
        let verdict = runtime.on_file_event(&canary_event(pid), 1_000);
        (runtime, verdict)
    }

    #[test]
    fn a_failed_suspend_with_a_network_block_stays_listed_and_can_be_lifted() {
        let (mut runtime, verdict) = runtime_with_failed_suspend(22412, "isolate_only");
        let EventVerdict::Frozen(outcome) = verdict else {
            panic!("expected a critical response, got {verdict:?}");
        };
        assert!(!outcome.response.fully_frozen, "the suspend failed");
        assert!(outcome.response.network_isolated(), "the WFP block landed");
        assert!(outcome.response.isolated_without_freeze());
        assert!(runtime.control().suspended_pids().is_empty());
        assert!(matches!(
            runtime.isolator().isolation_state(),
            IsolationState::ProcessBlocked(pids) if pids == vec![22412]
        ));

        // incident.json exists and says what happened: not frozen, isolated, no dump.
        let artifacts = outcome
            .artifacts
            .as_ref()
            .expect("the isolate-only response writes an incident");
        assert!(artifacts.incident_path.is_file());
        let document: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&artifacts.incident_path).expect("read"))
                .expect("json");
        assert_eq!(document["frozen"], serde_json::json!(false));
        assert_eq!(document["pid"], serde_json::json!(22412));
        assert!(document["dump"].is_null());
        let steps = document["response_steps"].as_array().expect("steps");
        assert!(
            steps
                .iter()
                .any(|step| step.as_str() == Some("isolate:22412:ok")),
            "the block is in the steps: {steps:?}"
        );
        assert!(
            steps.iter().any(|step| step
                .as_str()
                .unwrap_or("")
                .starts_with("suspend:22412:fail")),
            "the failed suspend is in the steps: {steps:?}"
        );

        // The status snapshot the tray reads: active alert + the isolated PID and image.
        let status = runtime.status_snapshot("1.3.1", 5, &[], 1_100);
        assert_eq!(status.active_alerts, 1);
        assert_eq!(status.frozen_processes.len(), 1);
        let row = &status.frozen_processes[0];
        assert_eq!(row.pid, 22412);
        assert!(
            row.image_path.ends_with("sim_22412.exe"),
            "{}",
            row.image_path
        );
        assert!(!row.suspended, "the tray must know it was not frozen");
        assert!(row.dump_path.is_none());
        assert_eq!(
            row.quarantine_dir.as_deref(),
            Some(
                outcome
                    .response
                    .quarantine_dir
                    .as_ref()
                    .expect("quarantine dir")
                    .display()
                    .to_string()
                    .as_str()
            )
        );

        // The housekeeping pass must keep it (it used to retain only `frozen` PIDs).
        let stats = runtime.prune_stale(5_000);
        assert_eq!(stats.frozen_records, 1);
        assert_eq!(
            runtime
                .status_snapshot("1.3.1", 6, &[], 5_100)
                .frozen_processes
                .len(),
            1
        );

        // The user presses `[오탐: 재개]` / `[격리 해제]`: the WFP block is lifted without a
        // restart, nothing is resumed because nothing was suspended, and the row is cleared.
        let action = UserAction::FalsePositiveResume {
            pid: 22412,
            add_to_whitelist: false,
            note: Some("false positive".to_string()),
        };
        let result = runtime.dispatch(&action, 6_000);
        assert!(result.accepted, "detail: {}", result.detail);
        assert!(
            result.detail.contains("unblock:22412:ok"),
            "{}",
            result.detail
        );
        assert!(
            result
                .detail
                .contains("resume:22412:skipped(not_suspended)"),
            "{}",
            result.detail
        );
        assert_eq!(runtime.isolator().isolation_state(), IsolationState::Normal);
        let after = runtime.status_snapshot("1.3.1", 7, &[], 6_100);
        assert!(after.frozen_processes.is_empty());
        assert_eq!(after.active_alerts, 0, "the alert was answered");
    }

    #[test]
    fn shutdown_lifts_a_network_only_block() {
        let (mut runtime, _) = runtime_with_failed_suspend(31337, "isolate_shutdown");
        assert!(matches!(
            runtime.isolator().isolation_state(),
            IsolationState::ProcessBlocked(_)
        ));
        let resumed = runtime.shutdown();
        assert!(resumed.is_empty(), "nothing was suspended");
        assert_eq!(runtime.isolator().isolation_state(), IsolationState::Normal);
    }

    /// A controller that behaves like the real `freezer::imp::process_tree`: the walk starts at
    /// the Attack Root, so depth 0 lists only that root and the detected child appears only when
    /// the tree is walked (issue #35).
    struct AttackRootChildControl {
        tree: Vec<ProcessInfo>,
    }

    impl ProcessControl for AttackRootChildControl {
        fn process_tree(
            &self,
            _root: ProcessId,
            max_depth: u8,
        ) -> Result<Vec<ProcessInfo>, OsError> {
            if max_depth == 0 {
                Ok(vec![self.tree[0].clone()])
            } else {
                Ok(self.tree.clone())
            }
        }

        fn suspend(&self, pid: ProcessId) -> Result<(), OsError> {
            Err(OsError::new(
                "NtSuspendProcess",
                format!("pid:{}: NTSTATUS 0xc0000022", pid.as_u32()),
            ))
        }

        fn resume(&self, _pid: ProcessId) -> Result<(), OsError> {
            Ok(())
        }

        fn terminate(&self, _pid: ProcessId) -> Result<(), OsError> {
            Ok(())
        }

        fn dump_private_readwrite(
            &self,
            _pid: ProcessId,
            _out_dir: &Path,
        ) -> Result<blackwall_core::traits::DumpReport, OsError> {
            Err(OsError::new("dump", "not dumped"))
        }
    }

    #[test]
    fn a_detected_child_of_a_protected_attack_root_keeps_its_image_path() {
        // Issue #35: the `detection` line logged `image_path=""` because `describe_process`
        // asked for depth 0, which only lists the Attack Root (MapleStory.exe). The detected
        // child (DwarfAxe.exe) is found in the full tree now, so the alert and the tray row
        // carry the real image.
        let root = ProcessInfo::root(18196, r"D:\Maple\MapleStory.exe", 1);
        let mut child = ProcessInfo::root(22412, r"D:\Maple\NxOverlay\DwarfAxe.exe", 2);
        child.parent = Some(ProcessId(18196));
        child.group = ProcessGroupId::for_pid(18196);
        let control = AttackRootChildControl {
            tree: vec![root, child],
        };
        let mut runtime = Runtime::new(
            RuntimeConfig::new(quarantine_root("attack_root_child")),
            control,
            MockNetworkIsolator::default(),
            Box::new(NoFastPathFilter),
        );

        let verdict = runtime.on_file_event(&canary_event(22412), 1_000);
        let EventVerdict::Frozen(outcome) = verdict else {
            panic!("expected a response, got {verdict:?}");
        };
        assert_eq!(outcome.alert.pid, 22412);
        assert!(
            outcome.alert.image_path.ends_with("DwarfAxe.exe"),
            "the alert names the detected program: {:?}",
            outcome.alert.image_path
        );
        assert!(
            !outcome.response.fully_frozen,
            "the protected root refused suspend"
        );
        assert!(outcome.response.isolated_without_freeze());

        let status = runtime.status_snapshot("1.3.1", 1, &[], 1_100);
        assert_eq!(status.frozen_processes.len(), 1);
        assert_eq!(
            status.frozen_processes[0].image_path,
            r"D:\Maple\NxOverlay\DwarfAxe.exe"
        );
        assert!(!status.frozen_processes[0].suspended);
    }

    // --------------------------------------------------------- false-positive hardening

    #[test]
    fn signed_rename_burst_is_ignored_using_os_image_not_renamed_document() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control
            .tree
            .borrow_mut()
            .push(ProcessInfo::root(810, r"C:\Apps\signed.exe", 1));
        let mut runtime = Runtime::new(
            RuntimeConfig::new(quarantine_root("fp_rename_signed")),
            control,
            MockNetworkIsolator::with_log(log.clone()),
            Box::new(SkipSigned),
        );
        let mut burst = None;
        for index in 0..blackwall_core::high_entropy::RENAME_BURST_MIN {
            let event = FileEvent {
                path: PathBuf::from(format!(r"C:\Users\me\docs\file{index}.enc")),
                action: FileAction::Renamed,
                at_ms: 1_000 + u64::from(index),
                pid: Some(ProcessId(810)),
                old_path: Some(PathBuf::from(format!(r"C:\Users\me\docs\file{index}.docx"))),
            };
            if let Some(verdict) = runtime.note_file_activity(&event, 1_000 + u64::from(index)) {
                burst = Some(verdict);
            }
        }
        assert_eq!(burst, Some(EventVerdict::Ignored("authenticode_signed")));
        assert!(log.calls().is_empty());
    }

    #[test]
    fn watchdog_kill_with_empty_image_still_skips_signed_os_binary() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control
            .tree
            .borrow_mut()
            .push(ProcessInfo::root(811, r"C:\Apps\signed.exe", 1));
        let mut runtime = Runtime::new(
            RuntimeConfig::new(quarantine_root("fp_wd_signed")),
            control,
            MockNetworkIsolator::with_log(log.clone()),
            Box::new(SkipSigned),
        );
        let verdict = runtime.on_watchdog_kill(ProcessId(811), Path::new(""), 1_000);
        assert_eq!(verdict, EventVerdict::Ignored("authenticode_signed"));
        assert!(log.calls().is_empty());
    }

    #[test]
    fn canary_outside_protected_roots_is_ignored_when_roots_are_configured() {
        let dir = quarantine_root("fp_canary_scope");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control
            .tree
            .borrow_mut()
            .push(ProcessInfo::root(812, r"C:\Temp\sim.exe", 1));
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            MockNetworkIsolator::with_log(log.clone()),
            Box::new(NoFastPathFilter),
        );
        runtime.set_protected_roots(vec![dir.clone()]);

        let outside = FileEvent {
            path: PathBuf::from(r"C:\Users\me\AppData\Local\Temp\!00_bw_canary_01.docx"),
            action: FileAction::Modified,
            at_ms: 1_000,
            pid: Some(ProcessId(812)),
            old_path: None,
        };
        assert_eq!(
            runtime.on_file_event(&outside, 1_000),
            EventVerdict::Ignored("outside_protected_roots")
        );
        assert!(log.calls().is_empty());

        let inside = FileEvent {
            path: dir.join("!00_bw_canary_01.docx"),
            action: FileAction::Modified,
            at_ms: 1_100,
            pid: Some(ProcessId(812)),
            old_path: None,
        };
        assert!(matches!(
            runtime.on_file_event(&inside, 1_100),
            EventVerdict::Frozen(_)
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn exfil_gate_2_skips_signed_and_excluded_socket_owners_without_disconnecting() {
        let dir = quarantine_root("fp_exfil_signed");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let parent = ProcessInfo::root(820, dir.join("reader.exe"), 1);
        let mut child_signed = ProcessInfo::root(821, r"C:\Apps\signed.exe", 2);
        child_signed.parent = Some(ProcessId(820));
        child_signed.group = ProcessGroupId::for_pid(820);
        let mut child_excluded = ProcessInfo::root(822, r"C:\Windows\System32\svchost.exe", 3);
        child_excluded.parent = Some(ProcessId(820));
        child_excluded.group = ProcessGroupId::for_pid(820);
        control.set_tree(vec![parent, child_signed, child_excluded]);
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            MockNetworkIsolator::with_log(log.clone()),
            Box::new(SkipSigned),
        );
        runtime.set_system_root(r"C:\Windows");
        runtime.set_protected_roots(vec![dir.clone()]);
        runtime.note_process(820, 4, 100, Some(&dir.join("reader.exe")), 0);
        runtime.note_process(821, 820, 200, Some(Path::new(r"C:\Apps\signed.exe")), 0);
        runtime.note_process(
            822,
            820,
            300,
            Some(Path::new(r"C:\Windows\System32\svchost.exe")),
            0,
        );

        let mut endpoints = HashMap::new();
        endpoints.insert(821, vec![endpoint(821, "203.0.113.9", 443)]);
        endpoints.insert(822, vec![endpoint(822, "203.0.113.10", 443)]);
        let disconnected = Arc::new(std::sync::Mutex::new(Vec::new()));
        runtime.set_socket_inspector(Box::new(FakeSockets {
            endpoints,
            disconnected: disconnected.clone(),
        }));

        for index in 0..64u32 {
            runtime.note_read_open(
                ProcessId(820),
                &dir.join(format!("doc_{index}.txt")),
                1_000 + u64::from(index),
            );
        }
        assert!(runtime.check_exfil_suspects(2_000).is_empty());
        assert!(disconnected.lock().expect("lock").is_empty());
        assert!(log.calls().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn exfil_gate_2_ignores_rfc1918_and_clears_suspect_slot_after_firing() {
        let dir = quarantine_root("fp_exfil_rfc1918");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let image = dir.join("agent.exe");
        std::fs::write(&image, b"MZ-agent").expect("image");
        control.set_tree(vec![ProcessInfo::root(830, image.clone(), 1)]);
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            MockNetworkIsolator::with_log(log.clone()),
            Box::new(NoFastPathFilter),
        );
        runtime.set_protected_roots(vec![dir.clone()]);
        runtime.note_process(830, 4, 100, Some(&image), 0);

        let mut lan_endpoints = HashMap::new();
        lan_endpoints.insert(830, vec![endpoint(830, "172.30.1.93", 443)]);
        runtime.set_socket_inspector(Box::new(FakeSockets {
            endpoints: lan_endpoints,
            disconnected: Arc::new(std::sync::Mutex::new(Vec::new())),
        }));
        for index in 0..64u32 {
            runtime.note_read_open(
                ProcessId(830),
                &dir.join(format!("f_{index}.txt")),
                1_000 + u64::from(index),
            );
        }
        assert!(runtime.check_exfil_suspects(2_000).is_empty());
        assert!(log.calls().is_empty());

        let mut pub_endpoints = HashMap::new();
        pub_endpoints.insert(830, vec![endpoint(830, "203.0.113.9", 443)]);
        let disconnected = Arc::new(std::sync::Mutex::new(Vec::new()));
        runtime.set_socket_inspector(Box::new(FakeSockets {
            endpoints: pub_endpoints,
            disconnected: disconnected.clone(),
        }));
        let verdicts = runtime.check_exfil_suspects(2_100);
        assert_eq!(verdicts.len(), 1);
        assert!(matches!(verdicts[0], EventVerdict::Frozen(_)));
        assert!(!runtime.exfil.is_suspect(830, 2_100));
        assert!(runtime.check_exfil_suspects(2_200).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn header_write_event_skips_signed_writers_and_benign_png_to_jpeg_conversions() {
        let dir = quarantine_root("fp_header_guard");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let unsigned = dir.join("writer.exe");
        std::fs::write(&unsigned, b"MZ-writer").expect("unsigned");
        control.set_tree(vec![
            ProcessInfo::root(840, r"C:\Apps\signed.exe", 1),
            ProcessInfo::root(841, unsigned.clone(), 2),
        ]);
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            MockNetworkIsolator::with_log(log.clone()),
            Box::new(SkipSigned),
        );
        runtime.set_protected_roots(vec![dir.clone()]);
        runtime.note_process(840, 4, 100, Some(Path::new(r"C:\Apps\signed.exe")), 0);
        runtime.note_process(841, 4, 200, Some(&unsigned), 0);

        let mut png = vec![0u8; 8_192];
        png[0..8].copy_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        let target = dir.join("photo.dat");
        std::fs::write(&target, &png).expect("png");

        // Signed writer is ignored completely (even on random overwrite).
        assert!(runtime
            .note_file_write_event(ProcessId(840), &target, 1_000)
            .is_none());
        let mut random = pseudo_random(42, 8_192);
        std::fs::write(&target, &random).expect("overwrite");
        assert!(runtime
            .note_file_write_event(ProcessId(840), &target, 1_100)
            .is_none());
        assert_eq!(runtime.score(840, 1_100), 0);

        // Unsigned PNG -> JPEG conversion is ignored.
        std::fs::write(&target, &png).expect("png");
        assert!(runtime
            .note_file_write_event(ProcessId(841), &target, 1_200)
            .is_none());
        random[0..3].copy_from_slice(&[0xFF, 0xD8, 0xFF]);
        std::fs::write(&target, &random).expect("jpeg");
        assert!(runtime
            .note_file_write_event(ProcessId(841), &target, 1_300)
            .is_none());
        assert_eq!(runtime.score(841, 1_300), 0);

        // Three genuine random 4 KiB header destructions by unsigned writer still freeze.
        let mut last = None;
        for index in 0..3u32 {
            let file = dir.join(format!("img_{index}.dat"));
            std::fs::write(&file, &png).expect("seed");
            let now = 2_000 + u64::from(index) * 100;
            assert!(runtime
                .note_file_write_event(ProcessId(841), &file, now)
                .is_none());
            std::fs::write(&file, pseudo_random(70 + u64::from(index), 8_192)).expect("corrupt");
            last = runtime.note_file_write_event(ProcessId(841), &file, now + 20);
        }
        assert!(matches!(last, Some(EventVerdict::Frozen(_))));
        std::fs::remove_dir_all(&dir).ok();
    }

    // --------------------------------------------------- Wave A scenario regression suite

    #[test]
    fn scenario_maplestory_dwarfaxe_recycled_file_object_and_pristine_canary() {
        let dir = quarantine_root("sc_dwarfaxe_replay");
        let canary_spec = blackwall_core::canary::default_set()[0];
        let canary_path = dir.join(canary_spec.file_name());
        std::fs::write(
            &canary_path,
            blackwall_core::canary::generate_content(canary_spec),
        )
        .expect("canary");

        let attributor = Arc::new(crate::etw::FileAttributor::new());
        let recent = Arc::new(crate::etw::RecentProcessTable::new());
        let mut processor = crate::etw::EtwProcessor::new(attributor, recent);

        // Explorer opens the decoy on FileObject 0xCAFE.
        let open = crate::etw::EtwRecord {
            provider: crate::etw::EtwProvider::KernelFile,
            event_id: crate::etw::FILE_CREATE_ID,
            header_pid: 4000,
            at_ms: 1_000,
            fields: crate::etw::RawFields {
                file_name: Some(canary_path.display().to_string()),
                file_object: Some(0xCAFE),
                ..crate::etw::RawFields::default()
            },
        };
        let _ = processor.on_record(&open, 1_000);

        // DwarfAxe.exe (different PID 22412) writes using a recycled address before Close.
        let write = crate::etw::EtwRecord {
            provider: crate::etw::EtwProvider::KernelFile,
            event_id: crate::etw::FILE_WRITE_ID,
            header_pid: 22412,
            at_ms: 1_010,
            fields: crate::etw::RawFields {
                file_object: Some(0xCAFE),
                ..crate::etw::RawFields::default()
            },
        };
        assert_eq!(
            processor.on_record(&write, 1_010),
            crate::etw::EtwOutcome::Ignored("unnamed_file_event")
        );
        // Even if resolved via another path, the decoy double-guard proves it is pristine.
        assert!(crate::canary_guard::is_pristine_decoy(&canary_path));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scenario_dev_uv_cargo_git_storm_with_public_socket_and_quoted_recovery_cmd_is_clean() {
        let dir = quarantine_root("sc_dev_storm");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let image = dir.join("uv.exe");
        control.set_tree(vec![ProcessInfo::root(901, image.clone(), 1)]);
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            MockNetworkIsolator::with_log(log.clone()),
            Box::new(NoFastPathFilter),
        );
        runtime.set_protected_roots(vec![dir.clone()]);
        runtime.note_process(901, 4, 100, Some(&image), 0);

        let mut endpoints = HashMap::new();
        endpoints.insert(901, vec![endpoint(901, "151.101.1.63", 443)]);
        let disconnected = Arc::new(std::sync::Mutex::new(Vec::new()));
        runtime.set_socket_inspector(Box::new(FakeSockets {
            endpoints,
            disconnected: disconnected.clone(),
        }));

        // 100 unique reads inside .venv, .git, target/debug, node_modules -> zero counts.
        for index in 0..100u32 {
            let sub = match index % 4 {
                0 => r"project\.venv\Lib\site-packages",
                1 => r"project\.git\objects",
                2 => r"project\target\debug\deps",
                _ => r"project\node_modules\pkg",
            };
            let path = dir.join(sub).join(format!("item_{index}.dat"));
            assert!(runtime
                .note_read_open(ProcessId(901), &path, 1_000 + u64::from(index))
                .is_none());
            let event = FileEvent {
                path: dir.join(sub).join(format!("out_{index}.staged")),
                action: FileAction::Renamed,
                at_ms: 1_200 + u64::from(index),
                pid: Some(ProcessId(901)),
                old_path: Some(path),
            };
            assert!(runtime
                .note_file_activity(&event, 1_200 + u64::from(index))
                .is_none());
        }
        assert!(runtime.check_exfil_suspects(2_000).is_empty());
        assert_eq!(
            crate::etw::detect_recovery_disable(
                r#"git commit -m "fix vssadmin delete shadows /all false positive""#
            ),
            None
        );
        assert!(runtime.alerts().is_empty());
        assert!(runtime.frozen_records().is_empty());
        assert!(disconnected.lock().expect("lock").is_empty());
        assert!(log.calls().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scenario_backup_lan_nas_sync_over_rfc1918_and_ipv6_ula_is_never_frozen() {
        let dir = quarantine_root("sc_nas_backup");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let image = dir.join("rclone.exe");
        control.set_tree(vec![ProcessInfo::root(902, image.clone(), 1)]);
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            MockNetworkIsolator::with_log(log.clone()),
            Box::new(NoFastPathFilter),
        );
        runtime.set_protected_roots(vec![dir.clone()]);
        runtime.note_process(902, 4, 100, Some(&image), 0);

        let mut endpoints = HashMap::new();
        endpoints.insert(
            902,
            vec![
                endpoint(902, "192.168.1.50", 445),
                endpoint(902, "10.0.0.20", 443),
                endpoint(902, "172.30.1.93", 8443),
                endpoint(902, "fd12:3456:789a::1", 443),
            ],
        );
        let disconnected = Arc::new(std::sync::Mutex::new(Vec::new()));
        runtime.set_socket_inspector(Box::new(FakeSockets {
            endpoints,
            disconnected: disconnected.clone(),
        }));

        for index in 0..100u32 {
            let _ = runtime.note_read_open(
                ProcessId(902),
                &dir.join(format!("backup_{index}.docx")),
                1_000 + u64::from(index),
            );
        }
        assert!(runtime.check_exfil_suspects(2_000).is_empty());
        assert!(runtime.frozen_records().is_empty());
        assert!(disconnected.lock().expect("lock").is_empty());
        assert!(log.calls().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scenario_korean_av_and_cloud_sync_real_roots_ignored_while_spoofs_freeze() {
        let dir = quarantine_root("sc_korean_av_spoof");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.set_tree(vec![
            ProcessInfo::root(910, r"C:\Program Files\AhnLab\V3Lite\V3Svc.exe", 1),
            ProcessInfo::root(911, r"C:\Program Files\Naver\MYBOX\MyBox.exe", 2),
            ProcessInfo::root(912, r"C:\Users\me\Downloads\MyBox.exe", 3),
            ProcessInfo::root(913, r"C:\Users\Public\V3Svc.exe", 4),
        ]);
        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            MockNetworkIsolator::with_log(log.clone()),
            Box::new(NoFastPathFilter),
        );
        assert_eq!(
            runtime.on_file_event(&canary_event(910), 1_000),
            EventVerdict::Ignored("excluded_security_product")
        );
        assert_eq!(
            runtime.on_file_event(&canary_event(911), 1_010),
            EventVerdict::Ignored("excluded_cloud_sync")
        );
        assert!(matches!(
            runtime.on_file_event(&canary_event(912), 1_020),
            EventVerdict::Frozen(_)
        ));
        assert!(matches!(
            runtime.on_file_event(&canary_event(913), 1_030),
            EventVerdict::Frozen(_)
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scenario_etw_name_delete_pid4_and_paging_flush_interleaved_with_cross_pid_reuse() {
        let attributor = Arc::new(crate::etw::FileAttributor::new());
        let recent = Arc::new(crate::etw::RecentProcessTable::new());
        let mut processor = crate::etw::EtwProcessor::new(attributor.clone(), recent);

        // NameDelete from System (PID 4) is dropped entirely.
        let name_del = crate::etw::EtwRecord {
            provider: crate::etw::EtwProvider::KernelFile,
            event_id: crate::etw::FILE_NAME_DELETE_ID,
            header_pid: 4,
            at_ms: 1_000,
            fields: crate::etw::RawFields {
                file_name: Some(r"C:\Users\me\Documents\!00_bw_canary_01.docx".to_string()),
                ..crate::etw::RawFields::default()
            },
        };
        assert_eq!(
            processor.on_record(&name_del, 1_000),
            crate::etw::EtwOutcome::Ignored("provider_event_not_used")
        );

        // Real writer PID 5000 opens and writes a document, then PID 4 flushes it.
        for i in 0..20u64 {
            let path = format!(r"C:\BlackWallSandbox\doc_{i}.txt");
            let obj = 0xA000 + i;
            let create = crate::etw::EtwRecord {
                provider: crate::etw::EtwProvider::KernelFile,
                event_id: crate::etw::FILE_CREATE_ID,
                header_pid: 5000,
                at_ms: 2_000 + i,
                fields: crate::etw::RawFields {
                    file_name: Some(path.clone()),
                    file_object: Some(obj),
                    ..crate::etw::RawFields::default()
                },
            };
            let _ = processor.on_record(&create, 2_000 + i);
            let write_real = crate::etw::EtwRecord {
                provider: crate::etw::EtwProvider::KernelFile,
                event_id: crate::etw::FILE_WRITE_ID,
                header_pid: 5000,
                at_ms: 2_010 + i,
                fields: crate::etw::RawFields {
                    file_object: Some(obj),
                    ..crate::etw::RawFields::default()
                },
            };
            let _ = processor.on_record(&write_real, 2_010 + i);
            // Cross-PID write on same FileObject rejected.
            let write_other = crate::etw::EtwRecord {
                provider: crate::etw::EtwProvider::KernelFile,
                event_id: crate::etw::FILE_WRITE_ID,
                header_pid: 6000,
                at_ms: 2_015 + i,
                fields: crate::etw::RawFields {
                    file_object: Some(obj),
                    ..crate::etw::RawFields::default()
                },
            };
            assert_eq!(
                processor.on_record(&write_other, 2_015 + i),
                crate::etw::EtwOutcome::Ignored("unnamed_file_event")
            );
            // System PID 4 flush must not overwrite PID 5000 in FileAttributor.
            let flush = crate::etw::EtwRecord {
                provider: crate::etw::EtwProvider::KernelFile,
                event_id: crate::etw::FILE_WRITE_ID,
                header_pid: 4,
                at_ms: 2_020 + i,
                fields: crate::etw::RawFields {
                    file_name: Some(path.clone()),
                    ..crate::etw::RawFields::default()
                },
            };
            let _ = processor.on_record(&flush, 2_020 + i);
            assert_eq!(attributor.lookup(Path::new(&path), 2_025 + i), Some(5000));
        }
    }

    #[test]
    fn scenario_signed_agent_under_windows_terminal_exfil_reads_never_freezes() {
        struct SignedClaudeFilter;
        impl FastPathFilter for SignedClaudeFilter {
            fn skip_reason(&self, _pid: ProcessId, image: &Path) -> Option<&'static str> {
                if image
                    .file_name()
                    .is_some_and(|name| name.eq_ignore_ascii_case("claude.exe"))
                {
                    Some("signed_binary")
                } else {
                    None
                }
            }
        }

        let dir = quarantine_root("sc_signed_claude_wt");
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let wt_image = PathBuf::from(
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.25.3521.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe",
        );
        let ps_image = PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        let claude_image = PathBuf::from(r"C:\Users\pllop\.local\bin\claude.exe");
        let mut ps_info = ProcessInfo::root(5108, ps_image.clone(), 20);
        ps_info.parent = Some(ProcessId(19368));
        ps_info.group = ProcessGroupId::for_pid(19368);
        let mut claude_info = ProcessInfo::root(19192, claude_image.clone(), 30);
        claude_info.parent = Some(ProcessId(5108));
        claude_info.group = ProcessGroupId::for_pid(19368);
        control.set_tree(vec![
            ProcessInfo::root(19368, wt_image.clone(), 10),
            ps_info,
            claude_info,
        ]);

        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            MockNetworkIsolator::with_log(log.clone()),
            Box::new(SignedClaudeFilter),
        );
        runtime.set_protected_roots(vec![dir.clone()]);
        runtime.note_process(19368, 19236, 10, Some(&wt_image), 10);
        runtime.note_process(5108, 19368, 20, Some(&ps_image), 20);
        runtime.note_process(19192, 5108, 30, Some(&claude_image), 30);

        let mut endpoints = HashMap::new();
        endpoints.insert(19192, vec![endpoint(19192, "160.79.104.10", 443)]);
        let disconnected = Arc::new(std::sync::Mutex::new(Vec::new()));
        runtime.set_socket_inspector(Box::new(FakeSockets {
            endpoints,
            disconnected: disconnected.clone(),
        }));

        for index in 0..64u32 {
            assert!(runtime
                .note_read_open(
                    ProcessId(19192),
                    &dir.join(format!("workspace_doc_{index}.md")),
                    1_000 + u64::from(index),
                )
                .is_none());
        }
        assert!(runtime.check_exfil_suspects(2_000).is_empty());
        assert!(runtime.frozen_records().is_empty());
        assert!(runtime.alerts().is_empty());
        assert!(disconnected.lock().expect("lock").is_empty());
        assert!(log.calls().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }
}
