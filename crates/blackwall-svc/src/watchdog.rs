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
//!
//! ## A decoy that kills itself is not an attack (issue #7)
//!
//! A decoy can disappear without anybody touching it: a missing runtime DLL
//! (`STATUS_DLL_NOT_FOUND`), an image that Windows refuses, a policy that blocks the copy, or
//! a crash. Treating that as a kill is how the supervisor used to freeze an innocent program
//! that merely started at the wrong moment, and then restart the decoy every 250 ms forever.
//! [`DecoyExit::classify`] reads the exit code and how long the decoy lived and answers one of
//! five things; only [`DecoyExit::Terminated`] — a decoy that ran past
//! [`STARTUP_GRACE_MS`] and ended with an ordinary exit code — is treated as somebody else's
//! act. Everything else is reported ([`WatchdogEvent::Ended`]), logged with its code, and
//! restarted on [`RestartPolicy`]'s clock: doubling waits up to [`RESTART_MAX_DELAY_MS`] and a
//! breaker ([`BREAKER_THRESHOLD`]) that stops the loop for [`SUSPENDED_RETRY_MS`] at a time.
//! A decoy that stays up for [`HEALTHY_UPTIME_MS`] clears all of it.
//!
//! The trade-off is deliberate and one-sided: a process that terminates a decoy with exit code
//! 0 is indistinguishable from a decoy that left on its own, so it is *not* frozen. The death
//! is still logged as evidence, the decoy is still replaced, and the rest of the product is
//! untouched — freezing an innocent program is the worse failure (KH-023).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use blackwall_core::decoy::{
    self, DecoyExitRecord, DecoyHealthFile, DecoyRecord, KillAttemptReport,
};

use crate::etw::RecentProcessTable;

/// Sub-directory of the data directory that holds decoy executables and their registry.
pub const WATCHDOG_SUBDIR: &str = "watchdogs";
/// File name of the registry inside [`WATCHDOG_SUBDIR`].
pub const REGISTRY_FILE: &str = "registry.json";
/// File name of the supervisor's own state inside [`WATCHDOG_SUBDIR`].
pub const HEALTH_FILE: &str = "health.json";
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

/// A decoy younger than this cannot have been killed by anybody: Windows has not finished
/// loading it yet, and a start-up failure arrives within a few milliseconds. A death inside
/// this window is a start-up failure whatever the exit code says (issue #7).
pub const STARTUP_GRACE_MS: u64 = 3_000;
/// First wait before replacing a decoy that ended on its own.
pub const RESTART_BASE_DELAY_MS: u64 = 500;
/// Longest wait between replacements (doubling stops here).
pub const RESTART_MAX_DELAY_MS: u64 = 60_000;
/// Wait before replacing a decoy another process killed. Short on purpose: the pattern has to
/// be back before the attacker can use the gap, but not so short that a kill loop spins.
pub const RESTART_AFTER_KILL_MS: u64 = 500;
/// Self-exits in a row that trip the breaker.
pub const BREAKER_THRESHOLD: u32 = 5;
/// While the breaker is tripped, a decoy is retried this rarely — enough to recover from a
/// transient cause (an antivirus quarantine that is later released) without a restart loop.
pub const SUSPENDED_RETRY_MS: u64 = 600_000;
/// A decoy that lives this long is trusted again: the failure streak and the waits reset.
pub const HEALTHY_UPTIME_MS: u64 = 60_000;

/// `STATUS_DLL_NOT_FOUND` — the executable started but a DLL it imports is missing. The most
/// common reason a decoy copy cannot run beside a runtime that was not copied with it.
pub const STATUS_DLL_NOT_FOUND: u32 = 0xC000_0135;

/// While nothing happens the health file only carries an older stamp; rewriting it four times
/// a second would be pointless I/O for a service whose whole point is a small footprint.
pub const HEALTH_REFRESH_MS: u64 = 30_000;

/// Name of an `NTSTATUS` value a process can exit with, when it is one this product meets.
fn nt_status_name(code: u32) -> Option<&'static str> {
    match code {
        0xC000_0005 => Some("STATUS_ACCESS_VIOLATION"),
        0xC000_001D => Some("STATUS_ILLEGAL_INSTRUCTION"),
        0xC000_007B => Some("STATUS_INVALID_IMAGE_FORMAT"),
        0xC000_0135 => Some("STATUS_DLL_NOT_FOUND"),
        0xC000_0139 => Some("STATUS_ENTRYPOINT_NOT_FOUND"),
        0xC000_0142 => Some("STATUS_DLL_INIT_FAILED"),
        0xC000_0409 => Some("STATUS_NO_MEMORY"),
        _ => None,
    }
}

/// How a decoy's life ended, read from its exit code and how long it lived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecoyExit {
    /// Exit code 0: the decoy left on its own (its service is gone, or something it trusts
    /// asked it to stop). Never an attack — an attacker can send the same code.
    SelfExit {
        /// Raw exit code.
        code: u32,
        /// Milliseconds the decoy lived.
        uptime_ms: u64,
    },
    /// It never got going: a missing DLL, an image Windows refuses, or any exit inside
    /// [`STARTUP_GRACE_MS`]. Nobody was killed here; the decoy cannot run on this host.
    StartFailed {
        /// Raw exit code.
        code: u32,
        /// Milliseconds the decoy lived.
        uptime_ms: u64,
        /// Why, in words (`STATUS_DLL_NOT_FOUND`, …).
        reason: &'static str,
    },
    /// It ran, then ended with a serious `NTSTATUS` code — a crash nobody caused on purpose.
    Crashed {
        /// Raw exit code.
        code: u32,
        /// Milliseconds the decoy lived.
        uptime_ms: u64,
        /// The `NTSTATUS` name.
        status: &'static str,
    },
    /// It ran, then ended with an ordinary exit code: another process terminated it.
    /// This is the only reading that names a killer.
    Terminated {
        /// Raw exit code the killer chose (`taskkill /F` uses 1).
        code: u32,
        /// Milliseconds the decoy lived.
        uptime_ms: u64,
    },
    /// The exit code could not be read. Evidence that it is gone, nothing more.
    Unknown {
        /// Milliseconds the decoy lived.
        uptime_ms: u64,
    },
}

impl DecoyExit {
    /// Reads a death from the exit code (when it could be read) and the decoy's age.
    pub fn classify(code: Option<u32>, uptime_ms: u64) -> Self {
        let Some(code) = code else {
            return DecoyExit::Unknown { uptime_ms };
        };
        if uptime_ms < STARTUP_GRACE_MS {
            let reason = nt_status_name(code).unwrap_or("exited inside the start-up window");
            return DecoyExit::StartFailed {
                code,
                uptime_ms,
                reason,
            };
        }
        match code {
            0 => DecoyExit::SelfExit { code, uptime_ms },
            // `TerminateProcess(handle, (UINT)-1)` — the other code a killer commonly picks,
            // and not one any self-respecting process crashes with.
            0xFFFF_FFFF => DecoyExit::Terminated { code, uptime_ms },
            code if code >= 0xC000_0000 => DecoyExit::Crashed {
                code,
                uptime_ms,
                status: nt_status_name(code).unwrap_or("NTSTATUS"),
            },
            code => DecoyExit::Terminated { code, uptime_ms },
        }
    }

    /// `true` only when the death points at another process.
    pub fn is_external(&self) -> bool {
        matches!(self, DecoyExit::Terminated { .. })
    }

    /// Short machine-readable name for logs and the health file.
    pub fn kind(&self) -> &'static str {
        match self {
            DecoyExit::SelfExit { .. } => "self_exit",
            DecoyExit::StartFailed { .. } => "start_failed",
            DecoyExit::Crashed { .. } => "crashed",
            DecoyExit::Terminated { .. } => "terminated",
            DecoyExit::Unknown { .. } => "unknown",
        }
    }

    /// The exit code, when it was readable.
    pub fn code(&self) -> Option<u32> {
        match self {
            DecoyExit::SelfExit { code, .. }
            | DecoyExit::StartFailed { code, .. }
            | DecoyExit::Crashed { code, .. }
            | DecoyExit::Terminated { code, .. } => Some(*code),
            DecoyExit::Unknown { .. } => None,
        }
    }

    /// How long the decoy lived.
    pub fn uptime_ms(&self) -> u64 {
        match self {
            DecoyExit::SelfExit { uptime_ms, .. }
            | DecoyExit::StartFailed { uptime_ms, .. }
            | DecoyExit::Crashed { uptime_ms, .. }
            | DecoyExit::Terminated { uptime_ms, .. }
            | DecoyExit::Unknown { uptime_ms } => *uptime_ms,
        }
    }

    /// One line a human can read in the log or the doctor.
    pub fn describe(&self) -> String {
        match self {
            DecoyExit::SelfExit { code, uptime_ms } => {
                format!("exited with code {code} after {uptime_ms} ms")
            }
            DecoyExit::StartFailed {
                code,
                uptime_ms,
                reason,
            } => format!("could not start: {reason} (exit code 0x{code:08X} after {uptime_ms} ms)"),
            DecoyExit::Crashed {
                code,
                uptime_ms,
                status,
            } => format!("crashed with {status} (0x{code:08X}) after {uptime_ms} ms"),
            DecoyExit::Terminated { code, uptime_ms } => {
                format!("terminated by another process (exit code {code}) after {uptime_ms} ms")
            }
            DecoyExit::Unknown { uptime_ms } => {
                format!("ended after {uptime_ms} ms and its exit code could not be read")
            }
        }
    }
}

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
    /// Exit code of a decoy that is no longer alive (`None` while it runs, or when the code
    /// could not be read). Windows reports `0xC0000135` as a negative `i32` through
    /// `std::process::ExitStatus::code`, so the value is widened back to `u32`.
    fn exit_code(&mut self) -> Option<u32>;
    /// Stops the decoy because *we* asked (never reported as an attack).
    fn stop(&mut self);
}

/// Decoy backed by a real child process.
#[derive(Debug)]
pub struct ChildDecoy {
    child: std::process::Child,
    /// The status `try_wait` returned once the process was reaped; the exit code lives here
    /// because `wait` may only be called once.
    status: Option<std::process::ExitStatus>,
}

impl ChildDecoy {
    /// Wraps a spawned child.
    pub fn new(child: std::process::Child) -> Self {
        Self {
            child,
            status: None,
        }
    }
}

impl DecoyHandle for ChildDecoy {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn is_alive(&mut self) -> bool {
        if self.status.is_some() {
            return false;
        }
        match self.child.try_wait() {
            Ok(None) => true,
            // Reaped (exited): remember how, so the death can be classified.
            Ok(Some(status)) => {
                self.status = Some(status);
                false
            }
            // Unreadable: either way it is no longer protecting anything.
            Err(_) => false,
        }
    }

    fn exit_code(&mut self) -> Option<u32> {
        let status = self.status.as_ref()?;
        status.code().map(|code| code as u32)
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
    /// When the decoy was started (Unix epoch milliseconds), so a death can be aged.
    started_at_ms: u64,
    /// `true` once the decoy has lived past [`HEALTHY_UPTIME_MS`].
    healthy: bool,
    reported: bool,
}

/// Something the supervisor noticed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogEvent {
    /// Another process ended the decoy: the attack the decoy exists to catch.
    Killed {
        /// The decoy that is gone.
        decoy: DecoySpec,
        /// When the death was observed (Unix epoch milliseconds).
        detected_at_ms: u64,
        /// How its life ended.
        exit: DecoyExit,
    },
    /// The decoy ended on its own (start failure, self-exit, crash). Evidence, not an attack:
    /// nobody is named and nothing is frozen (issue #7).
    Ended {
        /// The decoy that is gone.
        decoy: DecoySpec,
        /// When the death was observed (Unix epoch milliseconds).
        detected_at_ms: u64,
        /// How its life ended.
        exit: DecoyExit,
    },
}

impl WatchdogEvent {
    /// The death this event reports.
    pub fn exit(&self) -> &DecoyExit {
        match self {
            WatchdogEvent::Killed { exit, .. } | WatchdogEvent::Ended { exit, .. } => exit,
        }
    }

    /// The decoy that is gone.
    pub fn decoy(&self) -> &DecoySpec {
        match self {
            WatchdogEvent::Killed { decoy, .. } | WatchdogEvent::Ended { decoy, .. } => decoy,
        }
    }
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

    /// Adds a decoy to watch, started at `started_at_ms`.
    pub fn adopt(&mut self, spec: DecoySpec, handle: Box<dyn DecoyHandle>, started_at_ms: u64) {
        self.decoys.push(TrackedDecoy {
            spec,
            handle,
            started_at_ms,
            healthy: false,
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

    /// Checks every decoy; each unexpected death is reported once, as a kill when the exit
    /// points at another process and as a plain end when it does not.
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
            let uptime_ms = now_ms.saturating_sub(decoy.started_at_ms);
            let exit = DecoyExit::classify(decoy.handle.exit_code(), uptime_ms);
            let spec = decoy.spec.clone();
            events.push(if exit.is_external() {
                WatchdogEvent::Killed {
                    decoy: spec,
                    detected_at_ms: now_ms,
                    exit,
                }
            } else {
                WatchdogEvent::Ended {
                    decoy: spec,
                    detected_at_ms: now_ms,
                    exit,
                }
            });
        }
        events
    }

    /// Counts the decoys that have just lived past [`HEALTHY_UPTIME_MS`] and marks them, so
    /// the restart policy learns that the host can keep a decoy alive after all.
    pub fn note_healthy(&mut self, now_ms: u64) -> usize {
        let mut recovered = 0;
        for decoy in &mut self.decoys {
            if decoy.healthy || now_ms.saturating_sub(decoy.started_at_ms) < HEALTHY_UPTIME_MS {
                continue;
            }
            if decoy.handle.is_alive() {
                decoy.healthy = true;
                recovered += 1;
            }
        }
        recovered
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

/// What the restart policy wants done with a decoy slot right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartDecision {
    /// Start the replacement at once.
    Now,
    /// Wait until this Unix epoch millisecond stamp.
    At(u64),
    /// The breaker just tripped: stop the fast loop and retry [`SUSPENDED_RETRY_MS`] apart.
    Suspended {
        /// Self-exits in a row that tripped it.
        failures: u32,
    },
}

/// When a lost decoy may be replaced, and when the loop has to stop (issue #7).
///
/// Two kinds of death, two clocks:
///
/// * a decoy another process killed is replaced after [`RESTART_AFTER_KILL_MS`] — the pattern
///   must come back quickly, and the failure streak is not involved;
/// * a decoy that ended on its own (or could not be started at all) is replaced on a doubling
///   wait starting at [`RESTART_BASE_DELAY_MS`], and [`BREAKER_THRESHOLD`] in a row trip the
///   breaker, after which retries are [`SUSPENDED_RETRY_MS`] apart instead of every quarter
///   of a second.
///
/// A decoy that lives [`HEALTHY_UPTIME_MS`] clears everything ([`Self::on_healthy`]): the host
/// clearly can run one, so the next failure starts from the short wait again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartPolicy {
    consecutive_failures: u32,
    delay_ms: u64,
    next_attempt_at_ms: u64,
    suspended: bool,
    restarts: u64,
    kills: u64,
    ends: u64,
    last_exit: Option<DecoyExit>,
    last_exit_at_ms: u64,
    last_decoy: Option<(u32, u32)>,
    suspected_pid: Option<u32>,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl RestartPolicy {
    /// A fresh policy: nothing has failed yet and the first replacement may start at once.
    pub fn new() -> Self {
        Self {
            consecutive_failures: 0,
            delay_ms: RESTART_BASE_DELAY_MS,
            next_attempt_at_ms: 0,
            suspended: false,
            restarts: 0,
            kills: 0,
            ends: 0,
            last_exit: None,
            last_exit_at_ms: 0,
            last_decoy: None,
            suspected_pid: None,
        }
    }

    /// A decoy is gone; when may its replacement start?
    pub fn on_death(
        &mut self,
        decoy_id: u32,
        decoy_pid: u32,
        now_ms: u64,
        exit: DecoyExit,
    ) -> RestartDecision {
        self.last_exit_at_ms = now_ms;
        self.last_decoy = Some((decoy_id, decoy_pid));
        self.suspected_pid = None;
        let external = exit.is_external();
        self.last_exit = Some(exit);
        if external {
            self.kills = self.kills.saturating_add(1);
            self.next_attempt_at_ms = now_ms.saturating_add(RESTART_AFTER_KILL_MS);
            return RestartDecision::At(self.next_attempt_at_ms);
        }
        self.ends = self.ends.saturating_add(1);
        self.fail(now_ms)
    }

    /// Starting a decoy failed outright (no process at all); same clock as a self-exit.
    pub fn on_spawn_failure(&mut self, now_ms: u64) -> RestartDecision {
        self.ends = self.ends.saturating_add(1);
        self.fail(now_ms)
    }

    /// A death somebody else already explained (an upgrade hand-off): replace it quickly, but
    /// do not charge it to the failure streak — the host can run a decoy, `msiexec` was just
    /// replacing the one it had.
    pub fn on_suppressed_death(
        &mut self,
        decoy_id: u32,
        decoy_pid: u32,
        now_ms: u64,
        exit: DecoyExit,
    ) -> RestartDecision {
        self.last_exit_at_ms = now_ms;
        self.last_decoy = Some((decoy_id, decoy_pid));
        self.suspected_pid = None;
        self.last_exit = Some(exit);
        self.next_attempt_at_ms = now_ms.saturating_add(RESTART_AFTER_KILL_MS);
        RestartDecision::At(self.next_attempt_at_ms)
    }

    /// The shared failure clock: doubling wait, then the breaker.
    fn fail(&mut self, now_ms: u64) -> RestartDecision {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if !self.suspended && self.consecutive_failures >= BREAKER_THRESHOLD {
            self.suspended = true;
            self.next_attempt_at_ms = now_ms.saturating_add(SUSPENDED_RETRY_MS);
            return RestartDecision::Suspended {
                failures: self.consecutive_failures,
            };
        }
        if self.suspended {
            self.next_attempt_at_ms = now_ms.saturating_add(SUSPENDED_RETRY_MS);
            return RestartDecision::At(self.next_attempt_at_ms);
        }
        let delay = self
            .delay_ms
            .clamp(RESTART_BASE_DELAY_MS, RESTART_MAX_DELAY_MS);
        self.next_attempt_at_ms = now_ms.saturating_add(delay);
        self.delay_ms = delay.saturating_mul(2).min(RESTART_MAX_DELAY_MS);
        RestartDecision::At(self.next_attempt_at_ms)
    }

    /// A decoy lived long enough to be trusted: the streak, the wait and the breaker reset.
    pub fn on_healthy(&mut self) {
        self.consecutive_failures = 0;
        self.delay_ms = RESTART_BASE_DELAY_MS;
        self.suspended = false;
    }

    /// Records that a replacement was actually started.
    pub fn record_restart(&mut self) {
        self.restarts = self.restarts.saturating_add(1);
    }

    /// Remembers which process the attributor named for the last death.
    pub fn set_last_suspect(&mut self, pid: u32) {
        self.suspected_pid = Some(pid);
    }

    /// `true` when the next replacement may start now.
    pub fn is_due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_attempt_at_ms
    }

    /// When the next replacement may start.
    pub fn next_attempt_at_ms(&self) -> u64 {
        self.next_attempt_at_ms
    }

    /// `true` while the breaker has stopped the fast loop.
    pub fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// Self-exits (or start failures) in a row.
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Replacements started.
    pub fn restarts(&self) -> u64 {
        self.restarts
    }

    /// Deaths another process was named for.
    pub fn kills(&self) -> u64 {
        self.kills
    }

    /// Deaths nobody was named for.
    pub fn ends(&self) -> u64 {
        self.ends
    }

    /// The most recent death.
    pub fn last_exit(&self) -> Option<&DecoyExit> {
        self.last_exit.as_ref()
    }

    /// When the most recent death was observed.
    pub fn last_exit_at_ms(&self) -> u64 {
        self.last_exit_at_ms
    }

    /// The process the attributor named for the last death, if it named one.
    pub fn suspected_pid(&self) -> Option<u32> {
        self.suspected_pid
    }

    /// The decoy (`id`, `pid`) that died last.
    pub fn last_decoy(&self) -> Option<(u32, u32)> {
        self.last_decoy
    }
}

/// Builds the record `--doctor` and the VM test read.
pub fn health_record(
    now_ms: u64,
    target: u32,
    live: &[DecoySpec],
    policy: &RestartPolicy,
) -> DecoyHealthFile {
    let last_exit = policy.last_exit().map(|exit| {
        let (decoy_id, decoy_pid) = policy.last_decoy().unwrap_or((0, 0));
        DecoyExitRecord {
            decoy_id,
            decoy_pid,
            exit_code: exit.code(),
            uptime_ms: exit.uptime_ms(),
            kind: exit.kind().to_string(),
            detail: exit.describe(),
            at_ms: policy.last_exit_at_ms(),
            suspected_pid: policy.suspected_pid(),
        }
    });
    DecoyHealthFile {
        version: decoy::DECOY_SCHEMA_VERSION,
        updated_at_ms: now_ms,
        target,
        decoys: live.iter().map(DecoySpec::to_record).collect(),
        consecutive_failures: policy.consecutive_failures(),
        suspended: policy.is_suspended(),
        next_restart_at_ms: Some(policy.next_attempt_at_ms()),
        restarts: policy.restarts(),
        kills: policy.kills(),
        ends: policy.ends(),
        last_exit,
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
        let self_pid = std::process::id();
        let candidates: Vec<u32> = self
            .recent
            .candidates(since, detected_at_ms)
            .into_iter()
            .filter(|entry| {
                entry.pid != decoy.pid
                    && entry.pid != 0
                    && entry.pid != 4
                    && entry.pid != self_pid
                    && !decoy::is_decoy_image(&entry.image)
            })
            .map(|entry| entry.pid)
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

/// Path of the health file inside `dir`.
pub fn health_path(dir: &Path) -> PathBuf {
    dir.join(HEALTH_FILE)
}

/// Writes the supervisor's own state for tooling and the doctor.
pub fn publish_health(dir: &Path, health: &DecoyHealthFile) -> Result<(), String> {
    decoy::write_health(&health_path(dir), health)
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
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    struct MockDecoy {
        pid: u32,
        alive: Arc<AtomicBool>,
        stopped: Arc<AtomicBool>,
        exit_code: Arc<AtomicU32>,
        has_code: bool,
    }

    impl DecoyHandle for MockDecoy {
        fn pid(&self) -> u32 {
            self.pid
        }

        fn is_alive(&mut self) -> bool {
            self.alive.load(Ordering::SeqCst)
        }

        fn exit_code(&mut self) -> Option<u32> {
            if self.alive.load(Ordering::SeqCst) || !self.has_code {
                return None;
            }
            Some(self.exit_code.load(Ordering::SeqCst))
        }

        fn stop(&mut self) {
            self.stopped.store(true, Ordering::SeqCst);
            self.alive.store(false, Ordering::SeqCst);
        }
    }

    /// Registers a mock decoy started at `started_at_ms`; returns a handle to change its state.
    fn mock_decoy(
        supervisor: &mut WatchdogSupervisor,
        id: u32,
        pid: u32,
        started_at_ms: u64,
    ) -> Arc<AtomicBool> {
        mock_decoy_with_code(supervisor, id, pid, started_at_ms, Some(1))
    }

    fn mock_decoy_with_code(
        supervisor: &mut WatchdogSupervisor,
        id: u32,
        pid: u32,
        started_at_ms: u64,
        code: Option<u32>,
    ) -> Arc<AtomicBool> {
        let alive = Arc::new(AtomicBool::new(true));
        let stopped = Arc::new(AtomicBool::new(false));
        let exit_code = Arc::new(AtomicU32::new(code.unwrap_or(0)));
        supervisor.adopt(
            DecoySpec::new(id, pid, format!("watchdogs/blackwall-wd-{id}.exe")),
            Box::new(MockDecoy {
                pid,
                alive: alive.clone(),
                stopped,
                exit_code,
                has_code: code.is_some(),
            }),
            started_at_ms,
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
        let alive = mock_decoy(&mut supervisor, 1, 500, 0);

        assert!(supervisor.poll(1_000).is_empty());
        alive.store(false, Ordering::SeqCst);

        let events = supervisor.poll(60_000);
        assert_eq!(events.len(), 1);
        let WatchdogEvent::Killed {
            decoy,
            detected_at_ms,
            exit,
        } = &events[0]
        else {
            panic!("a decoy that lived a minute and exited 1 is a kill: {events:?}");
        };
        assert_eq!(decoy.pid, 500);
        assert_eq!(*detected_at_ms, 60_000);
        assert_eq!(
            *exit,
            DecoyExit::Terminated {
                code: 1,
                uptime_ms: 60_000
            }
        );

        // A second poll must not report the same death again.
        assert!(supervisor.poll(60_100).is_empty());
        assert_eq!(supervisor.specs().len(), 1);
        supervisor.forget(500);
        assert!(supervisor.is_empty());
    }

    #[test]
    fn a_startup_failure_is_an_end_and_names_nobody() {
        // Issue #7: the VM's decoy copy could not find `VCRUNTIME140.dll` and died in ~10 ms.
        let mut supervisor = WatchdogSupervisor::new();
        let alive =
            mock_decoy_with_code(&mut supervisor, 1, 6372, 10_000, Some(STATUS_DLL_NOT_FOUND));
        alive.store(false, Ordering::SeqCst);

        let events = supervisor.poll(10_012);
        assert_eq!(events.len(), 1);
        match &events[0] {
            WatchdogEvent::Ended {
                decoy,
                detected_at_ms,
                exit,
            } => {
                assert_eq!(decoy.pid, 6372);
                assert_eq!(*detected_at_ms, 10_012);
                assert_eq!(exit.kind(), "start_failed");
                assert!(!exit.is_external(), "nobody is named for a start failure");
                assert_eq!(exit.uptime_ms(), 12);
                assert!(exit
                    .describe()
                    .contains("STATUS_DLL_NOT_FOUND (exit code 0xC0000135 after 12 ms)"));
            }
            other => panic!("a start failure must not be reported as a kill: {other:?}"),
        }
    }

    #[test]
    fn a_decoy_that_exits_by_itself_after_running_long_is_not_an_attack() {
        let mut supervisor = WatchdogSupervisor::new();
        let alive = mock_decoy_with_code(&mut supervisor, 1, 700, 0, Some(0));
        alive.store(false, Ordering::SeqCst);

        let events = supervisor.poll(120_000);
        assert!(matches!(events[0], WatchdogEvent::Ended { .. }));
        assert_eq!(events[0].exit().kind(), "self_exit");
    }

    #[test]
    fn a_crash_is_an_end_and_a_kill_is_not() {
        assert!(!DecoyExit::classify(Some(0xC000_0005), 60_000).is_external());
        assert_eq!(
            DecoyExit::classify(Some(0xC000_0005), 60_000).kind(),
            "crashed"
        );
        assert!(DecoyExit::classify(Some(1), 60_000).is_external());
        assert!(DecoyExit::classify(Some(0xFFFF_FFFF), 60_000).is_external());
        // Dying inside the start-up window is a start failure whatever the code is.
        assert!(!DecoyExit::classify(Some(1), STARTUP_GRACE_MS - 1).is_external());
        assert_eq!(DecoyExit::classify(Some(1), 10).kind(), "start_failed");
        // An unreadable code is evidence of a death, not of a killer.
        assert!(!DecoyExit::classify(None, 60_000).is_external());
        assert_eq!(DecoyExit::classify(None, 60_000).kind(), "unknown");
        // The grace boundary itself is a normal life, not a start-up failure.
        assert!(DecoyExit::classify(Some(1), STARTUP_GRACE_MS).is_external());
    }

    #[test]
    fn a_decoy_that_started_quickly_and_died_quickly_is_a_start_failure() {
        let mut supervisor = WatchdogSupervisor::new();
        let alive = mock_decoy_with_code(&mut supervisor, 1, 900, 5_000, Some(0));
        alive.store(false, Ordering::SeqCst);
        let events = supervisor.poll(5_200);
        assert_eq!(events[0].exit().kind(), "start_failed");
        assert!(!events[0].exit().is_external());
    }

    #[test]
    fn a_decoy_we_stopped_ourselves_is_not_an_attack() {
        let mut supervisor = WatchdogSupervisor::new();
        let _alive = mock_decoy(&mut supervisor, 1, 600, 1_000);
        supervisor.stop_all();
        assert!(supervisor.poll(1_000).is_empty());
        assert!(supervisor.is_empty());
    }

    #[test]
    fn a_long_lived_decoy_is_marked_healthy_once() {
        let mut supervisor = WatchdogSupervisor::new();
        let _alive = mock_decoy(&mut supervisor, 1, 601, 1_000);
        assert_eq!(supervisor.note_healthy(1_000 + HEALTHY_UPTIME_MS - 1), 0);
        assert_eq!(supervisor.note_healthy(1_000 + HEALTHY_UPTIME_MS), 1);
        assert_eq!(supervisor.note_healthy(1_000 + HEALTHY_UPTIME_MS + 1), 0);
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
                    exit_code: Arc::new(AtomicU32::new(1)),
                    has_code: true,
                }),
                0,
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
        mock_decoy(&mut supervisor, 1, 10, 0);
        mock_decoy(&mut supervisor, 2, 11, 0);
        assert_eq!(supervisor.next_id(), 3);
        supervisor.forget(11);
        assert_eq!(supervisor.next_id(), 2);
    }

    #[test]
    fn the_supervisor_tracks_how_many_decoys_are_alive() {
        let mut supervisor = WatchdogSupervisor::new();
        let first = mock_decoy(&mut supervisor, 1, 20, 0);
        let _second = mock_decoy(&mut supervisor, 2, 21, 0);
        assert_eq!(supervisor.alive_count(), 2);
        first.store(false, Ordering::SeqCst);
        assert_eq!(supervisor.alive_count(), 1);
    }

    #[test]
    fn a_start_failure_waits_longer_each_time_until_the_breaker_trips() {
        let mut policy = RestartPolicy::new();
        let mut now = 1_000;
        let mut waits = Vec::new();
        for _ in 0..(BREAKER_THRESHOLD - 1) {
            let decision = policy.on_death(
                1,
                500,
                now,
                DecoyExit::StartFailed {
                    code: STATUS_DLL_NOT_FOUND,
                    uptime_ms: 12,
                    reason: "STATUS_DLL_NOT_FOUND",
                },
            );
            let RestartDecision::At(at) = decision else {
                panic!("the breaker must not trip before {BREAKER_THRESHOLD}: {decision:?}");
            };
            waits.push(at - now);
            now = at;
        }
        assert_eq!(
            waits,
            vec![
                RESTART_BASE_DELAY_MS,
                RESTART_BASE_DELAY_MS * 2,
                RESTART_BASE_DELAY_MS * 4,
                RESTART_BASE_DELAY_MS * 8
            ],
            "each replacement waits twice as long"
        );
        assert!(!policy.is_suspended());

        let decision = policy.on_death(
            1,
            501,
            now,
            DecoyExit::SelfExit {
                code: 0,
                uptime_ms: 5,
            },
        );
        assert_eq!(
            decision,
            RestartDecision::Suspended {
                failures: BREAKER_THRESHOLD
            }
        );
        assert!(policy.is_suspended());
        assert_eq!(
            policy.next_attempt_at_ms() - now,
            SUSPENDED_RETRY_MS,
            "the breaker turns a 250 ms loop into a ten-minute probe"
        );

        // Another failure while suspended keeps the slow clock instead of re-tripping.
        let again = policy.on_spawn_failure(now);
        assert_eq!(again, RestartDecision::At(now + SUSPENDED_RETRY_MS));
        assert_eq!(policy.consecutive_failures(), BREAKER_THRESHOLD + 1);
    }

    #[test]
    fn a_killed_decoy_is_replaced_quickly_and_does_not_count_as_a_failure() {
        let mut policy = RestartPolicy::new();
        let decision = policy.on_death(
            1,
            500,
            10_000,
            DecoyExit::Terminated {
                code: 1,
                uptime_ms: 90_000,
            },
        );
        assert_eq!(
            decision,
            RestartDecision::At(10_000 + RESTART_AFTER_KILL_MS)
        );
        assert_eq!(policy.kills(), 1);
        assert_eq!(policy.ends(), 0);
        assert_eq!(policy.consecutive_failures(), 0);
        assert!(!policy.is_suspended());

        let mut now = 10_000;
        for _ in 0..(BREAKER_THRESHOLD * 2) {
            now += RESTART_AFTER_KILL_MS;
            policy.on_death(
                1,
                500,
                now,
                DecoyExit::Terminated {
                    code: 1,
                    uptime_ms: 1_000,
                },
            );
        }
        assert!(
            !policy.is_suspended(),
            "kills never trip the failure breaker"
        );
        assert_eq!(policy.kills(), 1 + BREAKER_THRESHOLD as u64 * 2);
    }

    #[test]
    fn a_healthy_decoy_clears_the_streak_and_the_breaker() {
        let mut policy = RestartPolicy::new();
        let mut now = 0;
        for _ in 0..BREAKER_THRESHOLD {
            now += 1_000;
            policy.on_spawn_failure(now);
        }
        assert!(policy.is_suspended());
        policy.on_healthy();
        assert!(!policy.is_suspended());
        assert_eq!(policy.consecutive_failures(), 0);
        let decision = policy.on_spawn_failure(now + 1);
        assert_eq!(
            decision,
            RestartDecision::At(now + 1 + RESTART_BASE_DELAY_MS),
            "the wait starts from the short end again"
        );
    }

    #[test]
    fn a_real_childs_exit_code_is_read_once_it_is_gone() {
        // The mock proves the supervisor's decision; this proves the handle underneath it —
        // `Child::try_wait` hands the status over exactly once, and that is where the exit code
        // has to be kept for the classifier (issue #7).
        #[cfg(windows)]
        let mut command = {
            let mut command = std::process::Command::new("cmd.exe");
            command.args(["/c", "exit 3"]);
            command
        };
        #[cfg(not(windows))]
        let mut command = {
            let mut command = std::process::Command::new("sh");
            command.args(["-c", "exit 3"]);
            command
        };
        let child = command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn");
        let mut decoy = ChildDecoy::new(child);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while decoy.is_alive() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!decoy.is_alive(), "the child exited");
        assert_eq!(
            decoy.exit_code(),
            Some(3),
            "the exit code survives try_wait"
        );
        assert!(decoy.pid() > 0);
    }

    #[test]
    fn the_health_record_names_the_last_exit_and_the_breaker() {
        let mut policy = RestartPolicy::new();
        policy.on_death(
            2,
            4242,
            50_000,
            DecoyExit::StartFailed {
                code: STATUS_DLL_NOT_FOUND,
                uptime_ms: 12,
                reason: "STATUS_DLL_NOT_FOUND",
            },
        );
        policy.record_restart();
        let live = vec![DecoySpec::new(1, 500, "watchdogs/blackwall-wd-1.exe")];
        let health = health_record(51_000, 2, &live, &policy);
        assert_eq!(health.target, 2);
        assert_eq!(health.decoys.len(), 1);
        assert_eq!(health.decoys[0].pid, 500);
        assert_eq!(health.restarts, 1);
        assert_eq!(health.ends, 1);
        assert!(!health.suspended);
        let last = health.last_exit.expect("a last exit");
        assert_eq!(last.decoy_id, 2);
        assert_eq!(last.decoy_pid, 4242);
        assert_eq!(last.exit_code, Some(STATUS_DLL_NOT_FOUND));
        assert_eq!(last.kind, "start_failed");
        assert_eq!(last.suspected_pid, None);
        assert_eq!(last.at_ms, 50_000);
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

    #[test]
    fn recent_process_attributor_skips_self_pid_and_sibling_decoys() {
        let recent = Arc::new(RecentProcessTable::new());
        let self_pid = std::process::id();
        recent.record(
            self_pid,
            PathBuf::from(r"C:\Program Files\BlackWall\blackwall-svc.exe"),
            9_500,
        );
        recent.record(
            777,
            PathBuf::from(r"C:\ProgramData\BlackWall\Quarantine\watchdogs\blackwall-wd-2.exe"),
            9_600,
        );
        let decoy = DecoySpec::new(1, 500, "blackwall-wd-1.exe");
        let attributor = RecentProcessAttributor::new(recent.clone());
        assert_eq!(
            attributor.attribute(&decoy, 10_000),
            KillAttribution::Unknown
        );

        recent.record(888, PathBuf::from(r"C:\Temp\attacker.exe"), 9_700);
        assert_eq!(
            attributor.attribute(&decoy, 10_000),
            KillAttribution::Unique(888)
        );
    }
}
