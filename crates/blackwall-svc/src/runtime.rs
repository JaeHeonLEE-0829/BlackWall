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
use blackwall_core::ipc::{AlertEvent, FrozenProcess, SignalHit, StatusSnapshot, UserAction};
use blackwall_core::pipeline::{DefenderPipeline, ResponseOutcome, FAST_DUMP_FILE};
use blackwall_core::scorer::{BehavioralScorer, ScoreSnapshot, Severity, Signal};
use blackwall_core::traits::{
    FileEvent, IsolationState, NetworkIsolator, OsError, ProcessControl, ProcessId, ProcessInfo,
};

use blackwall_intel::{Answer, ScanDepth};

use crate::allowlist::{AllowlistEntry, AllowlistStore};
use crate::artifacts::{self, ArtifactReport};
use crate::exclusions::ExclusionTable;
use crate::intel::IntelService;

/// Maximum depth used when walking the process tree of a suspect.
pub const MAX_TREE_DEPTH: u8 = 8;
/// PIDs that are never suspended: the idle and system processes.
pub const MIN_PROTECTED_PID: u32 = 4;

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
}

impl RuntimeConfig {
    /// Defaults with an explicit quarantine root.
    pub fn new(quarantine_root: impl Into<PathBuf>) -> Self {
        Self {
            quarantine_root: quarantine_root.into(),
            max_dump_bytes: 128 * 1024 * 1024,
            protected_pids: Vec::new(),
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
    /// Detection → response latency in milliseconds.
    pub latency_ms: u64,
}

impl DetectionOutcome {
    /// Quarantine directory holding this incident.
    pub fn quarantine_dir(&self) -> Option<&Path> {
        self.response.quarantine_dir.as_deref()
    }
}

/// One process frozen by this session.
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

/// Detection runtime.
pub struct Runtime<C: ProcessControl, N: NetworkIsolator> {
    pipeline: DefenderPipeline<C, N>,
    scorer: BehavioralScorer,
    filter: Box<dyn FastPathFilter>,
    protected: HashSet<u32>,
    frozen: HashSet<u32>,
    handled: HashMap<u32, HandledProcess>,
    records: Vec<FrozenRecord>,
    alerts: Vec<AlertEvent>,
    actions: Vec<ActionOutcome>,
    handled_alerts: u32,
    allowlist: Arc<AllowlistStore>,
    intel: Option<Arc<IntelService>>,
    ignored: u64,
    /// Never-freeze table (OS / AV / cloud sync / BlackWall itself), matched by image *and*
    /// directory so a payload named `svchost.exe` in `%TEMP%` is not excluded (KH-077).
    exclusions: ExclusionTable,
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
            handled: HashMap::new(),
            records: Vec::new(),
            alerts: Vec::new(),
            actions: Vec::new(),
            handled_alerts: 0,
            allowlist: Arc::new(AllowlistStore::in_memory()),
            intel: None,
            ignored: 0,
            exclusions: ExclusionTable::for_this_process(),
        }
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

        let Some(pid) = event.pid else {
            self.ignored += 1;
            return EventVerdict::Ignored("unattributed");
        };

        if self.protected.contains(&pid.as_u32()) {
            return EventVerdict::Ignored("protected_process");
        }

        let root = self.describe_process(pid, now_ms);
        let image_path = root.image_path.clone();

        if let Some(reason) = self.filter.skip_reason(pid, &image_path) {
            return EventVerdict::Ignored(reason);
        }
        // The OS, the anti-virus, a cloud-sync client or BlackWall itself touching a decoy is
        // not an attack: those programs read and replace files for a living, and a
        // catalog-signed binary can look unsigned to the Authenticode fast path (KH-077).
        if let Some(exclusion) = self.exclusions.classify(&image_path) {
            return EventVerdict::Ignored(exclusion.reason());
        }

        let snapshot = self
            .scorer
            .record_for_pid(pid.as_u32(), Signal::CanaryModify, now_ms);

        // `Score >= 60` is the Slow-Path band: the image is worth a digest lookup and, for
        // a suspicious process, a `yara-x` scan. A match adds +100 and escalates to Critical
        // in the same call (TDD 3.1.B / 4.1).
        let snapshot = self.maybe_intel_escalation(pid, &root, snapshot, event.at_ms, now_ms);

        if snapshot.severity != Severity::Critical {
            return EventVerdict::Suspicious {
                pid: pid.as_u32(),
                score: snapshot.score,
            };
        }

        self.respond_critical(pid, &root, &snapshot, event.at_ms, now_ms)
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
        if self.protected.contains(&pid.as_u32()) {
            return EventVerdict::Ignored("protected_process");
        }
        if let Some(reason) = self.filter.skip_reason(pid, image) {
            return EventVerdict::Ignored(reason);
        }

        // Prefer the image the OS reports for the PID; fall back to what the caller saw.
        let mut root = self.describe_process(pid, now_ms);
        if root.image_path.as_os_str().is_empty() {
            root.image_path = image.to_path_buf();
        }
        if let Some(exclusion) = self.exclusions.classify(&root.image_path) {
            return EventVerdict::Ignored(exclusion.reason());
        }

        let snapshot = self.scorer.record_for_pid(pid.as_u32(), signal, now_ms);
        let snapshot = escalate_definitive_signal(snapshot, signal);
        let snapshot = self.maybe_intel_escalation(pid, &root, snapshot, now_ms, now_ms);

        match snapshot.severity {
            Severity::Critical => self.respond_critical(pid, &root, &snapshot, now_ms, now_ms),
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

    /// Handles a `KilledProcessCanary` watchdog kill attempt (TDD 3.1, `+90`).
    ///
    /// A decoy only ever dies when something attacked it, so this signal is escalated to a
    /// critical response even though its TDD weight (90) is below the 100 threshold: the
    /// score stays honest in the incident report, the *severity* is raised. That is the
    /// Phase 2 DoD line "a decoy kill attempt freezes the attacking process immediately".
    pub fn on_watchdog_kill(&mut self, pid: ProcessId, image: &Path, now_ms: u64) -> EventVerdict {
        self.on_signal(pid, image, Signal::WatchdogKillAttempt, now_ms)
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
        let snapshot =
            self.scorer
                .record_for_pid(pid.as_u32(), Signal::ThreatIntelOrYaraMatch, now_ms);
        match self.respond_critical(pid, &root, &snapshot, now_ms, now_ms) {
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

        self.scorer
            .record_for_pid(pid.as_u32(), Signal::ThreatIntelOrYaraMatch, signal_at_ms)
    }

    /// Runs the freeze → isolate → dump pipeline for a critical score and writes the
    /// artifacts. One response per process (KH-019).
    fn respond_critical(
        &mut self,
        pid: ProcessId,
        root: &ProcessInfo,
        snapshot: &ScoreSnapshot,
        signal_at_ms: u64,
        now_ms: u64,
    ) -> EventVerdict {
        // One decision per process: without this, a process whose suspend failed (already
        // gone, or a leftover notification burst from a terminated process) would re-run
        // the whole response on every further event and pile up empty records (KH-019).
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

        let mut artifacts = None;
        let mut artifact_error = None;
        if let Some(dir) = &response.quarantine_dir {
            let mut reported = alert.clone();
            reported.frozen = response.fully_frozen;
            match artifacts::write_quarantine_artifacts(
                dir, &reported, &response, latency_ms, now_ms,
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
            // Only a process that is really suspended is listed by the tray: a failed
            // suspend means nothing is frozen and the user has nothing to decide.
            self.records.push(FrozenRecord {
                pid: pid.as_u32(),
                group_id: alert.group_id,
                image_path: alert.image_path.clone(),
                score: alert.score,
                frozen_at_ms: now_ms,
                dump_path: response.dump.as_ref().map(|dump| dump.path.clone()),
                quarantine_dir: response.quarantine_dir.clone(),
            });
        }
        self.handled.insert(
            pid.as_u32(),
            HandledProcess {
                image_path: alert.image_path.clone(),
            },
        );
        self.alerts.push(alert.clone());

        // Phase 2: the incident also lands in SQLite, so the tray/timeline can query it
        // without walking the quarantine directories.
        if let (Some(intel), Some(dir)) = (self.intel.as_ref(), response.quarantine_dir.as_ref()) {
            let action = if response.fully_frozen {
                "FROZEN_DUMPED_ISOLATED"
            } else {
                "RESPONSE_INCOMPLETE"
            };
            let _ = intel.record_incident(&blackwall_intel::db::NewIncident {
                pid: alert.pid,
                image_path: alert.image_path.clone(),
                sha256: alert.sha256.clone(),
                score: alert.score,
                action_taken: action.to_string(),
                quarantine_dir: dir.display().to_string(),
                created_at: (now_ms / 1_000) as i64,
            });
        }

        EventVerdict::Frozen(Box::new(DetectionOutcome {
            alert,
            response,
            artifacts,
            artifact_error,
            latency_ms,
        }))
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
                })
                .collect(),
            active_alerts: (self.alerts.len() as u32).saturating_sub(self.handled_alerts),
            watched_directories: watched_directories
                .iter()
                .map(|dir| dir.display().to_string())
                .collect(),
            captured_at_ms: now_ms,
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
            let _ = self.pipeline.isolator().unblock_process(process);
        }
        self.frozen.clear();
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
        let mut details = Vec::new();
        let mut ok = true;

        match self.pipeline.control().resume(process) {
            Ok(()) => details.push(format!("resume:{pid}:ok")),
            Err(err) => {
                ok = false;
                details.push(format!("resume:{pid}:fail({err})"));
            }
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
                    Err(err) => details.push(format!("allowlist:fail({err})")),
                }
            }
        }

        // The decision ends the freeze as far as this session is concerned, whatever the
        // OS said: leaving the PID in `frozen` would report a stale entry to the tray and
        // block a later freeze of a restarted process. The `handled` entry is dropped too,
        // so the same process is frozen again if it tampers with a decoy once more.
        self.frozen.remove(&pid);
        self.handled.remove(&pid);
        self.forget_record(pid);
        self.handled_alerts = self.handled_alerts.saturating_add(1);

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
        self.forget_record(pid);
        self.handled.insert(pid, HandledProcess { image_path });
        self.handled_alerts = self.handled_alerts.saturating_add(1);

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

    fn describe_process(&self, pid: ProcessId, _now_ms: u64) -> ProcessInfo {
        match self.pipeline.control().process_tree(pid, 0) {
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
                r"C:\Users\lje\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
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
        assert_eq!(runtime.frozen_records().len(), 0, "nothing is frozen");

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
    fn a_recovery_disable_command_alone_is_suspicious_not_frozen() {
        let mut runtime = runtime_with_image(6002, "vssadmin");
        assert_eq!(
            runtime.on_signal(
                ProcessId(6002),
                Path::new(r"C:\Windows\System32\vssadmin.exe"),
                Signal::RecoveryDisableCmd,
                7_000
            ),
            EventVerdict::Suspicious {
                pid: 6002,
                score: 80
            }
        );
        assert!(runtime.frozen_records().is_empty());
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
}
