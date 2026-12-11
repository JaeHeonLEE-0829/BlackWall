//! `KilledProcessCanary` decoy watchdog.
//!
//! Ransomware kills the defence before it encrypts: `taskkill /F /IM blackwall-svc.exe`,
//! `net stop`, or a service-stop through the SCM. A service cannot watch its own death, so
//! BlackWall keeps small decoy processes alive next to it and watches *them*:
//!
//! ```text
//! service ──spawn──▶ blackwall-wd-1.exe  (sleep loop, no files, no network)
//!    │                     │
//!    │  poll 250 ms        │ attacker: TerminateProcess / taskkill
//!    ▼                     ▼
//!  decoy gone ──▶ WatchdogEvent::Killed ──▶ attribute suspect ──▶ +90 WatchdogKillAttempt
//!                                              (ETW ProcessStart history, or the
//!                                               test-harness report directory)
//! ```
//!
//! ## Why the attribution is careful
//!
//! A decoy that disappears can only be *our* decoy dying, so the death itself is reliable.
//! Naming the culprit is not: Windows does not hand out the PID that called
//! `TerminateProcess`. The two attributors here are
//!
//! * [`ReportDirectoryAttributor`] — the simulation channel of `blackwall-sim` (a real
//!   attacker writes nothing; the simulator reports its own PID so the end-to-end path is
//!   deterministic). Only enabled with `--watchdog-report-dir`, and it only accepts reports
//!   that name a decoy the supervisor actually owns;
//! * [`RecentProcessAttributor`] — ETW `ProcessStart` history. Exactly one process that
//!   appeared shortly before the decoy died is a suspect; two or more means "do not guess"
//!   (KH-023: a wrong guess freezes an innocent program).
//!
//! When nothing can be attributed the death is still reported and logged
//! (`watchdog_kill_unattributed`) — a tamper attempt that cannot be pinned on a process is
//! still evidence, it just cannot justify suspending anything.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use blackwall_core::decoy::{self, DecoyRecord, KillAttemptReport};

use crate::etw::RecentProcessTable;

/// Sub-directory of the data directory that holds decoy executables and their registry.
pub const WATCHDOG_SUBDIR: &str = "watchdogs";
/// File name of the registry inside [`WATCHDOG_SUBDIR`].
pub const REGISTRY_FILE: &str = "registry.json";
/// Directory the simulator writes kill-attempt reports into (test harness only).
pub const REPORT_SUBDIR: &str = "watchdog-attempts";
/// Prefix of a decoy executable (`blackwall-wd-1.exe`).
pub const DECOY_PREFIX: &str = "blackwall-wd";
/// How often the supervisor checks its decoys.
pub const WATCHDOG_POLL_MS: u64 = 250;
/// How far back an ETW process start may be to count as the killer.
pub const ATTRIBUTION_WINDOW_MS: u64 = 30_000;
/// Upper bound on decoys the service keeps alive (each process costs a few MB).
pub const MAX_DECOYS: u32 = 4;
/// Default number of decoys.
pub const DEFAULT_DECOYS: u32 = 1;

/// One decoy the supervisor is responsible for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoySpec {
    /// Ordinal, also part of the executable name.
    pub id: u32,
    /// PID of the running decoy.
    pub pid: u32,
    /// Executable path.
    pub image: PathBuf,
}

impl DecoySpec {
    /// Builds a spec; the image must be one of our decoy executables.
    pub fn new(id: u32, pid: u32, image: impl Into<PathBuf>) -> Self {
        Self {
            id,
            pid,
            image: image.into(),
        }
    }

    /// Registry record for this decoy.
    pub fn to_record(&self) -> DecoyRecord {
        DecoyRecord {
            id: self.id,
            pid: self.pid,
            image: self.image.display().to_string(),
        }
    }
}

/// A running decoy process.
pub trait DecoyHandle: Send {
    /// PID of the decoy.
    fn pid(&self) -> u32;
    /// `true` while the decoy is still running.
    fn is_alive(&mut self) -> bool;
    /// Stops the decoy because *we* asked (never reported as an attack).
    fn stop(&mut self);
}

/// Decoy backed by a real child process.
#[derive(Debug)]
pub struct ChildDecoy {
    child: std::process::Child,
}

impl ChildDecoy {
    /// Wraps a spawned child.
    pub fn new(child: std::process::Child) -> Self {
        Self { child }
    }
}

impl DecoyHandle for ChildDecoy {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn is_alive(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(None) => true,
            // Reaped (exited) or unreadable: either way it is no longer protecting anything.
            Ok(Some(_)) | Err(_) => false,
        }
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One decoy plus what the supervisor already decided about it.
struct TrackedDecoy {
    spec: DecoySpec,
    handle: Box<dyn DecoyHandle>,
    reported: bool,
}

/// Something the supervisor noticed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogEvent {
    /// A decoy process disappeared without being asked to.
    Killed {
        /// The decoy that is gone.
        decoy: DecoySpec,
        /// When the death was observed (Unix epoch milliseconds).
        detected_at_ms: u64,
    },
}

/// Watches decoy processes and reports each death exactly once.
#[derive(Default)]
pub struct WatchdogSupervisor {
    decoys: Vec<TrackedDecoy>,
    stopping: bool,
}

impl WatchdogSupervisor {
    /// Empty supervisor.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a decoy to watch.
    pub fn adopt(&mut self, spec: DecoySpec, handle: Box<dyn DecoyHandle>) {
        self.decoys.push(TrackedDecoy {
            spec,
            handle,
            reported: false,
        });
    }

    /// Decoys currently registered (dead ones included until reported).
    pub fn specs(&self) -> Vec<DecoySpec> {
        self.decoys.iter().map(|decoy| decoy.spec.clone()).collect()
    }

    /// Number of decoys still alive.
    pub fn alive_count(&mut self) -> usize {
        let mut alive = 0;
        for decoy in &mut self.decoys {
            if decoy.handle.is_alive() {
                alive += 1;
            }
        }
        alive
    }

    /// `true` when no decoy is registered.
    pub fn is_empty(&self) -> bool {
        self.decoys.is_empty()
    }

    /// Next free ordinal, so a replacement keeps the naming scheme stable.
    pub fn next_id(&self) -> u32 {
        (1..=MAX_DECOYS)
            .find(|id| !self.decoys.iter().any(|decoy| decoy.spec.id == *id))
            .unwrap_or(MAX_DECOYS)
    }

    /// Checks every decoy; each unexpected death is reported once.
    pub fn poll(&mut self, now_ms: u64) -> Vec<WatchdogEvent> {
        let mut events = Vec::new();
        if self.stopping {
            return events;
        }
        for decoy in &mut self.decoys {
            if decoy.reported || decoy.handle.is_alive() {
                continue;
            }
            decoy.reported = true;
            events.push(WatchdogEvent::Killed {
                decoy: decoy.spec.clone(),
                detected_at_ms: now_ms,
            });
        }
        events
    }

    /// Removes a decoy we already reported, so a replacement can take its id.
    pub fn forget(&mut self, decoy_pid: u32) {
        self.decoys.retain(|decoy| decoy.spec.pid != decoy_pid);
    }

    /// Stops every decoy. Called on shutdown: those deaths are ours, not attacks.
    pub fn stop_all(&mut self) {
        self.stopping = true;
        for decoy in &mut self.decoys {
            decoy.handle.stop();
        }
        self.decoys.clear();
    }
}

impl Drop for WatchdogSupervisor {
    fn drop(&mut self) {
        if !self.stopping {
            for decoy in &mut self.decoys {
                decoy.handle.stop();
            }
        }
    }
}

/// Result of trying to name the process that killed a decoy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillAttribution {
    /// Exactly one process matches.
    Unique(u32),
    /// Several processes match; withholding is better than guessing (KH-023).
    Ambiguous(usize),
    /// Nothing matches.
    Unknown,
}

/// Names the process behind a decoy death.
pub trait KillAttributor {
    /// Attribution for `decoy`, observed dead at `detected_at_ms`.
    fn attribute(&self, decoy: &DecoySpec, detected_at_ms: u64) -> KillAttribution;
}

/// ETW `ProcessStart` history: a decoy that dies right after one process appeared was
/// killed by that process.
pub struct RecentProcessAttributor {
    recent: Arc<RecentProcessTable>,
    window_ms: u64,
}

impl RecentProcessAttributor {
    /// Attributor over the shared recent-process table.
    pub fn new(recent: Arc<RecentProcessTable>) -> Self {
        Self {
            recent,
            window_ms: ATTRIBUTION_WINDOW_MS,
        }
    }

    /// Attributor with an explicit look-back window (tests).
    pub fn with_window(recent: Arc<RecentProcessTable>, window_ms: u64) -> Self {
        Self { recent, window_ms }
    }
}

impl KillAttributor for RecentProcessAttributor {
    fn attribute(&self, decoy: &DecoySpec, detected_at_ms: u64) -> KillAttribution {
        let since = detected_at_ms.saturating_sub(self.window_ms);
        let candidates: Vec<u32> = self
            .recent
            .candidates(since, detected_at_ms)
            .into_iter()
            .map(|entry| entry.pid)
            .filter(|pid| *pid != decoy.pid && *pid != 0 && *pid != 4)
            .collect();
        match candidates.len() {
            0 => KillAttribution::Unknown,
            1 => KillAttribution::Unique(candidates[0]),
            count => KillAttribution::Ambiguous(count),
        }
    }
}

/// Reads kill-attempt reports written by `blackwall-sim`.
///
/// This is a **test harness channel**: a real attacker writes nothing, and a production
/// service never enables it (the flag is `--watchdog-report-dir`). Reports are only accepted
/// when they name one of the decoys the supervisor actually owns and fall inside the
/// attribution window; the file is deleted once consumed so one report cannot freeze two
/// different processes.
pub struct ReportDirectoryAttributor {
    dir: PathBuf,
    window_ms: u64,
}

impl ReportDirectoryAttributor {
    /// Attributor over `dir` (created when missing).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        let _ = std::fs::create_dir_all(&dir);
        Self {
            dir,
            window_ms: ATTRIBUTION_WINDOW_MS,
        }
    }

    /// Directory being watched.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Consumes a matching report, if any.
    fn take_report(&self, decoy: &DecoySpec, detected_at_ms: u64) -> Option<u32> {
        let entries = std::fs::read_dir(&self.dir).ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            let Ok(report) = decoy::read_kill_report(&path) else {
                // Leave a malformed file alone: it is not ours to delete.
                continue;
            };
            if report.decoy_pid != decoy.pid {
                continue;
            }
            if report.at_ms > detected_at_ms
                || detected_at_ms.saturating_sub(report.at_ms) > self.window_ms
            {
                continue;
            }
            if report.killer_pid == decoy.pid || report.killer_pid == 0 {
                continue;
            }
            let _ = std::fs::remove_file(&path);
            return Some(report.killer_pid);
        }
        None
    }
}

impl KillAttributor for ReportDirectoryAttributor {
    fn attribute(&self, decoy: &DecoySpec, detected_at_ms: u64) -> KillAttribution {
        match self.take_report(decoy, detected_at_ms) {
            Some(pid) => KillAttribution::Unique(pid),
            None => KillAttribution::Unknown,
        }
    }
}

/// Tries each attributor in order and returns the first answer that names a process.
pub struct ChainedAttributor {
    attributors: Vec<Box<dyn KillAttributor + Send + Sync>>,
}

impl ChainedAttributor {
    /// Builds a chain from the given attributors (highest confidence first).
    pub fn new(attributors: Vec<Box<dyn KillAttributor + Send + Sync>>) -> Self {
        Self { attributors }
    }

    /// `true` when there is nothing to ask.
    pub fn is_empty(&self) -> bool {
        self.attributors.is_empty()
    }
}

impl KillAttributor for ChainedAttributor {
    fn attribute(&self, decoy: &DecoySpec, detected_at_ms: u64) -> KillAttribution {
        let mut ambiguous = 0usize;
        for attributor in &self.attributors {
            match attributor.attribute(decoy, detected_at_ms) {
                KillAttribution::Unique(pid) => return KillAttribution::Unique(pid),
                KillAttribution::Ambiguous(count) => ambiguous = ambiguous.max(count),
                KillAttribution::Unknown => {}
            }
        }
        if ambiguous > 0 {
            KillAttribution::Ambiguous(ambiguous)
        } else {
            KillAttribution::Unknown
        }
    }
}

/// Spawns decoy processes. The service uses [`PlatformDecoySpawner`]; tests use the mock.
pub trait DecoySpawner {
    /// Starts one decoy with the given ordinal and executable path.
    fn spawn(&self, id: u32, image: &Path) -> Result<Box<dyn DecoyHandle>, String>;
}

/// Spawner that copies the running service executable next to the registry and starts it
/// with `--decoy`.
///
/// The copy is what makes the decoy a *decoy*: it shows up as `blackwall-wd-1.exe`, not as a
/// second `blackwall-svc.exe`, so an attacker that goes after the service by name hits the
/// real one and an attacker that enumerates "backup agents" hits the decoy.
#[derive(Debug, Clone)]
pub struct PlatformDecoySpawner {
    dir: PathBuf,
    source_exe: PathBuf,
}

impl PlatformDecoySpawner {
    /// Spawner rooted at `<data dir>/watchdogs`.
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self, String> {
        let source_exe = std::env::current_exe()
            .map_err(|err| format!("cannot locate the service executable: {err}"))?;
        Ok(Self {
            dir: dir.into(),
            source_exe,
        })
    }

    /// Directory holding decoy executables and the registry.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Paths used by decoy `id`.
    fn image_for(&self, id: u32) -> PathBuf {
        self.dir.join(format!("{DECOY_PREFIX}-{id}.exe"))
    }

    /// Copies the service binary to the decoy path when it is missing or older.
    fn ensure_image(&self, id: u32) -> Result<PathBuf, String> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|err| format!("{}: {err}", self.dir.display()))?;
        let image = self.image_for(id);
        let rebuild = match (
            std::fs::metadata(&image),
            std::fs::metadata(&self.source_exe),
        ) {
            (Ok(existing), Ok(source)) => match (existing.modified(), source.modified()) {
                (Ok(existing_at), Ok(source_at)) => existing_at < source_at,
                _ => true,
            },
            _ => true,
        };
        if rebuild {
            std::fs::copy(&self.source_exe, &image)
                .map_err(|err| format!("cannot create decoy {}: {err}", image.display()))?;
        }
        Ok(image)
    }
}

impl DecoySpawner for PlatformDecoySpawner {
    fn spawn(&self, id: u32, image: &Path) -> Result<Box<dyn DecoyHandle>, String> {
        // Only ever start a file this spawner itself produced.
        if image != self.image_for(id) || !decoy::is_decoy_image(image) {
            return Err(format!(
                "refusing to start a decoy from {}",
                image.display()
            ));
        }
        let image = self.ensure_image(id)?;
        let mut command = std::process::Command::new(&image);
        command
            .arg("--decoy")
            .arg("--decoy-id")
            .arg(id.to_string())
            // The decoy exits by itself when this PID disappears, so a force-killed service
            // never leaves a decoy holding the executable open.
            .arg("--decoy-parent")
            .arg(std::process::id().to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            /// `CREATE_NO_WINDOW` — a decoy must never flash a console window.
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let child = command
            .spawn()
            .map_err(|err| format!("cannot start decoy {}: {err}", image.display()))?;
        Ok(Box::new(ChildDecoy::new(child)))
    }
}

/// Path of the registry inside `dir`.
pub fn registry_path(dir: &Path) -> PathBuf {
    dir.join(REGISTRY_FILE)
}

/// Writes the current decoy list for tooling and the simulator.
pub fn publish_registry(dir: &Path, specs: &[DecoySpec], now_ms: u64) -> Result<(), String> {
    let records: Vec<DecoyRecord> = specs.iter().map(DecoySpec::to_record).collect();
    decoy::write_registry(&registry_path(dir), &records, now_ms)
}

/// Reads the decoy list a previous run left behind (shutdown cleanup, diagnostics).
pub fn read_published_registry(dir: &Path) -> Vec<DecoyRecord> {
    decoy::read_registry(&registry_path(dir)).unwrap_or_default()
}

/// Writes a kill-attempt report (used by the simulator and by the service's own tests).
pub fn write_attempt(dir: &Path, report: &KillAttemptReport) -> Result<PathBuf, String> {
    let path = dir.join(format!("{}.json", report.killer_pid));
    decoy::write_kill_report(&path, report)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MockDecoy {
        pid: u32,
        alive: Arc<AtomicBool>,
        stopped: Arc<AtomicBool>,
    }

    impl DecoyHandle for MockDecoy {
        fn pid(&self) -> u32 {
            self.pid
        }

        fn is_alive(&mut self) -> bool {
            self.alive.load(Ordering::SeqCst)
        }

        fn stop(&mut self) {
            self.stopped.store(true, Ordering::SeqCst);
            self.alive.store(false, Ordering::SeqCst);
        }
    }

    fn mock_decoy(supervisor: &mut WatchdogSupervisor, id: u32, pid: u32) -> Arc<AtomicBool> {
        let alive = Arc::new(AtomicBool::new(true));
        let stopped = Arc::new(AtomicBool::new(false));
        supervisor.adopt(
            DecoySpec::new(id, pid, format!("watchdogs/blackwall-wd-{id}.exe")),
            Box::new(MockDecoy {
                pid,
                alive: alive.clone(),
                stopped,
            }),
        );
        alive
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_watchdog_{}_{}_{}",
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

    #[test]
    fn a_killed_decoy_is_reported_exactly_once() {
        let mut supervisor = WatchdogSupervisor::new();
        let alive = mock_decoy(&mut supervisor, 1, 500);

        assert!(supervisor.poll(1_000).is_empty());
        alive.store(false, Ordering::SeqCst);

        let events = supervisor.poll(2_000);
        assert_eq!(events.len(), 1);
        let WatchdogEvent::Killed {
            decoy,
            detected_at_ms,
        } = &events[0];
        assert_eq!(decoy.pid, 500);
        assert_eq!(*detected_at_ms, 2_000);

        // A second poll must not report the same death again.
        assert!(supervisor.poll(2_100).is_empty());
        assert_eq!(supervisor.specs().len(), 1);
        supervisor.forget(500);
        assert!(supervisor.is_empty());
    }

    #[test]
    fn a_decoy_we_stopped_ourselves_is_not_an_attack() {
        let mut supervisor = WatchdogSupervisor::new();
        let _alive = mock_decoy(&mut supervisor, 1, 600);
        supervisor.stop_all();
        assert!(supervisor.poll(1_000).is_empty());
        assert!(supervisor.is_empty());
    }

    #[test]
    fn dropping_the_supervisor_stops_its_decoys() {
        let stopped = Arc::new(AtomicBool::new(false));
        let alive = Arc::new(AtomicBool::new(true));
        {
            let mut supervisor = WatchdogSupervisor::new();
            supervisor.adopt(
                DecoySpec::new(1, 700, "blackwall-wd-1.exe"),
                Box::new(MockDecoy {
                    pid: 700,
                    alive: alive.clone(),
                    stopped: stopped.clone(),
                }),
            );
        }
        assert!(
            stopped.load(Ordering::SeqCst),
            "no orphan decoy left behind"
        );
    }

    #[test]
    fn replacement_ids_are_reused_in_order() {
        let mut supervisor = WatchdogSupervisor::new();
        mock_decoy(&mut supervisor, 1, 10);
        mock_decoy(&mut supervisor, 2, 11);
        assert_eq!(supervisor.next_id(), 3);
        supervisor.forget(11);
        assert_eq!(supervisor.next_id(), 2);
    }

    #[test]
    fn the_supervisor_tracks_how_many_decoys_are_alive() {
        let mut supervisor = WatchdogSupervisor::new();
        let first = mock_decoy(&mut supervisor, 1, 20);
        let _second = mock_decoy(&mut supervisor, 2, 21);
        assert_eq!(supervisor.alive_count(), 2);
        first.store(false, Ordering::SeqCst);
        assert_eq!(supervisor.alive_count(), 1);
    }

    #[test]
    fn a_single_recent_process_is_named_as_the_killer() {
        let recent = Arc::new(RecentProcessTable::new());
        recent.record(4242, PathBuf::from("blackwall-sim.exe"), 9_500);
        let attributor = RecentProcessAttributor::new(recent);
        let decoy = DecoySpec::new(1, 500, "blackwall-wd-1.exe");

        assert_eq!(
            attributor.attribute(&decoy, 10_000),
            KillAttribution::Unique(4242)
        );
    }

    #[test]
    fn two_recent_processes_are_ambiguous_and_nobody_is_frozen() {
        let recent = Arc::new(RecentProcessTable::new());
        recent.record(111, PathBuf::from("a.exe"), 9_500);
        recent.record(222, PathBuf::from("b.exe"), 9_600);
        let attributor = RecentProcessAttributor::new(recent);
        let decoy = DecoySpec::new(1, 500, "blackwall-wd-1.exe");

        assert_eq!(
            attributor.attribute(&decoy, 10_000),
            KillAttribution::Ambiguous(2)
        );
    }

    #[test]
    fn a_process_that_started_long_ago_is_not_a_candidate() {
        let recent = Arc::new(RecentProcessTable::new());
        recent.record(111, PathBuf::from("a.exe"), 1_000);
        let attributor = RecentProcessAttributor::with_window(recent, 5_000);
        let decoy = DecoySpec::new(1, 500, "blackwall-wd-1.exe");
        assert_eq!(
            attributor.attribute(&decoy, 60_000),
            KillAttribution::Unknown
        );
    }

    #[test]
    fn the_decoy_itself_and_kernel_pids_are_never_suspects() {
        let recent = Arc::new(RecentProcessTable::new());
        recent.record(500, PathBuf::from("blackwall-wd-1.exe"), 9_500);
        recent.record(4, PathBuf::from("System"), 9_500);
        let attributor = RecentProcessAttributor::new(recent);
        let decoy = DecoySpec::new(1, 500, "blackwall-wd-1.exe");
        assert_eq!(
            attributor.attribute(&decoy, 10_000),
            KillAttribution::Unknown
        );
    }

    #[test]
    fn a_test_report_names_the_killer_once_and_is_consumed() {
        let dir = temp_dir("report");
        let attributor = ReportDirectoryAttributor::new(&dir);
        let decoy = DecoySpec::new(1, 500, "blackwall-wd-1.exe");

        assert_eq!(
            attributor.attribute(&decoy, 10_000),
            KillAttribution::Unknown
        );

        let report = KillAttemptReport::new(4242, 500, 9_900);
        let path = write_attempt(&dir, &report).expect("write report");

        assert_eq!(
            attributor.attribute(&decoy, 10_000),
            KillAttribution::Unique(4242)
        );
        assert!(!path.exists(), "a consumed report is deleted");
        assert_eq!(
            attributor.attribute(&decoy, 10_100),
            KillAttribution::Unknown
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_report_for_another_decoy_or_an_old_attempt_is_ignored() {
        let dir = temp_dir("report_mismatch");
        let attributor = ReportDirectoryAttributor::new(&dir);
        let decoy = DecoySpec::new(1, 500, "blackwall-wd-1.exe");

        write_attempt(&dir, &KillAttemptReport::new(4242, 999, 99_900)).expect("wrong decoy");
        write_attempt(&dir, &KillAttemptReport::new(4243, 500, 1_000)).expect("stale");
        write_attempt(&dir, &KillAttemptReport::new(500, 500, 99_900)).expect("self kill");
        assert_eq!(
            attributor.attribute(&decoy, 100_000),
            KillAttribution::Unknown
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn malformed_reports_are_left_alone() {
        let dir = temp_dir("report_malformed");
        let attributor = ReportDirectoryAttributor::new(&dir);
        let decoy = DecoySpec::new(1, 500, "blackwall-wd-1.exe");
        let path = dir.join("broken.json");
        std::fs::write(&path, b"{ not json").expect("write");
        assert_eq!(
            attributor.attribute(&decoy, 10_000),
            KillAttribution::Unknown
        );
        assert!(path.exists(), "not ours to delete");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_chain_prefers_the_first_attributor_that_names_a_process() {
        let recent = Arc::new(RecentProcessTable::new());
        recent.record(111, PathBuf::from("a.exe"), 9_500);
        recent.record(222, PathBuf::from("b.exe"), 9_600);
        let dir = temp_dir("chain");
        let decoy = DecoySpec::new(1, 500, "blackwall-wd-1.exe");

        let chain = ChainedAttributor::new(vec![
            Box::new(ReportDirectoryAttributor::new(&dir)),
            Box::new(RecentProcessAttributor::new(recent)),
        ]);
        // Nothing reported: the recent-process table is ambiguous, so nothing is named.
        assert_eq!(
            chain.attribute(&decoy, 10_000),
            KillAttribution::Ambiguous(2)
        );

        write_attempt(&dir, &KillAttemptReport::new(4242, 500, 9_950)).expect("report");
        assert_eq!(
            chain.attribute(&decoy, 10_000),
            KillAttribution::Unique(4242)
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_registry_lists_the_live_decoys() {
        let dir = temp_dir("registry");
        let specs = vec![
            DecoySpec::new(1, 500, "watchdogs/blackwall-wd-1.exe"),
            DecoySpec::new(2, 501, "watchdogs/blackwall-wd-2.exe"),
        ];
        publish_registry(&dir, &specs, 7_000).expect("publish");
        let records = read_published_registry(&dir);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].pid, 500);
        assert!(records[0].image.ends_with("blackwall-wd-1.exe"));
        assert_eq!(records[1].id, 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_platform_spawner_only_starts_its_own_decoy_images() {
        let dir = temp_dir("spawner");
        let spawner = PlatformDecoySpawner::new(&dir).expect("spawner");
        // A path outside the decoy directory is refused before any process is created.
        assert!(spawner
            .spawn(1, Path::new(r"C:\Windows\System32\notepad.exe"))
            .is_err());
        assert!(spawner.spawn(1, &dir.join("blackwall-wd-9.exe")).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
