//! The shutdown contract with the Service Control Manager.
//!
//! ## Why a service needs a written-down stop order
//!
//! The SCM has one lever and no patience: it asks the service to stop, waits for
//! `SERVICE_STOP_PENDING`, and if the checkpoints never advance it eventually kills the
//! process — mid-flush. What is lost when that happens is exactly what the user needs:
//!
//! | step | lost if the process dies first |
//! | :--- | :--- |
//! | resume frozen processes | a program stays suspended for ever (it only wakes up at reboot) |
//! | lift host isolation + clear the marker | the next start sees a stale marker and has to purge filters |
//! | release the single-instance lock | an SCM restart, an MSI upgrade or a manual start is refused as a duplicate |
//! | stop the pipe server | the tray waits on a pipe nobody will answer (KH-018) |
//! | stop the decoys / the watcher / ETW | a decoy process is orphaned holding the exe open |
//!
//! So the order below is not cosmetic. It is the list this module publishes, `main.rs`
//! executes it in that order, and a unit test fails if the published list and the executed
//! one drift apart.
//!
//! ## Why the reason matters
//!
//! `STOP` (the user or a script ran `sc stop`), `SHUTDOWN` (the machine is going down) and
//! `PRESHUTDOWN` (the machine *will* go down; the service has up to `WaitToKillServiceTimeout`
//! to say it is ready) need different budgets. A shutdown that also has to flush a dump needs
//! longer than a stop that only resumes a process, and a preshutdown that reports "done"
//! too early loses the same data a force-kill would.

use std::fmt;
use std::time::Duration;
/// Upper bound for a plain stop. The SCM's default `WaitToKillServiceTimeout` is 5 s, but a
/// service may keep reporting `STOP_PENDING` with advancing checkpoints, which resets that
/// timer — the budget here is about *our* patience, not the SCM's.
pub const STOP_BUDGET: Duration = Duration::from_secs(20);
/// How long the SCM thread waits for the worker **after** that budget ran out before it reports
/// `SERVICE_STOPPED` anyway (hardening wave 15).
///
/// `JoinHandle::join` has no deadline, and the service used to call it unconditionally after the
/// budget loop: a worker stuck in one uninterruptible call kept the service in `STOP_PENDING` for
/// ever, which is exactly the picture the SCM resolves by killing the process. Waiting is bounded
/// now, and the fact that it ran out is reported instead of hidden.
pub const WORKER_JOIN_GRACE: Duration = Duration::from_millis(1_500);
/// How often that bounded wait looks at the worker.
pub const WORKER_JOIN_POLL: Duration = Duration::from_millis(25);
/// Exit code reported when the flush ran out of time (documented for `--console` users, the
/// event log and the smoke test).
pub const EXIT_FLUSH_OVER_BUDGET: u32 = 4;
/// A machine shutdown gives a service more room than `sc stop`.
pub const SHUTDOWN_BUDGET: Duration = Duration::from_secs(30);
/// Preshutdown is the only control that comes with its own generous window (180 s by default),
/// and it exists for exactly this: a service that needs time and wants to say when it is done.
pub const PRESHUTDOWN_BUDGET: Duration = Duration::from_secs(90);
/// How often `STOP_PENDING` is re-reported while flushing.
pub const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(2);
/// The `wait_hint` reported with every pending status.
pub const WAIT_HINT: Duration = Duration::from_secs(5);

/// The published flush order. `main.rs` runs these steps in this order.
pub const FLUSH_STEPS: [&str; 7] = [
    "stop_new_work",
    "stop_decoys",
    "close_minifilter_port",
    "lift_isolation_and_resume_frozen",
    "release_instance_lock",
    "stop_pipe_server",
    "stop_watcher_and_etw",
];

/// Why the service is stopping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// `SERVICE_CONTROL_STOP`: the user, a script, or the installer upgrade path.
    Stop,
    /// `SERVICE_CONTROL_SHUTDOWN`: the machine is going down.
    Shutdown,
    /// `SERVICE_CONTROL_PRESHUTDOWN`: the machine will go down; report when we are ready.
    Preshutdown,
    /// The worker loop ended on its own (`--max-seconds`, a fatal configuration error, or a
    /// panic caught by the loop). No flush is needed; the SCM still has to be told.
    WorkerFinished,
    /// The SCM asked for status while we were running.
    Interrogate,
    /// A control this service does not implement.
    Unsupported,
}

impl StopReason {
    /// Name used in the log and in the tests.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Shutdown => "shutdown",
            Self::Preshutdown => "preshutdown",
            Self::WorkerFinished => "worker_finished",
            Self::Interrogate => "interrogate",
            Self::Unsupported => "unsupported",
        }
    }

    /// Whether this reason asks for a flush (and therefore for pending checkpoints).
    pub const fn needs_flush(self) -> bool {
        matches!(self, Self::Stop | Self::Shutdown | Self::Preshutdown)
    }

    /// How long the flush may take.
    pub const fn budget(self) -> Duration {
        match self {
            Self::Preshutdown => PRESHUTDOWN_BUDGET,
            Self::Shutdown => SHUTDOWN_BUDGET,
            _ => STOP_BUDGET,
        }
    }
}

impl fmt::Display for StopReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Waits, **bounded**, for a worker to finish.
///
/// This exists because `JoinHandle::join` cannot be given a deadline and the SCM cannot be left
/// waiting: the caller polls its own "is it finished" answer (the SCM entry point uses
/// `JoinHandle::is_finished`) and decides what to report when the time is up. The clock is the
/// real one here — the wait is about the process's life, not about a simulated schedule — so a
/// test asserts both ends: a worker that finishes is noticed promptly, and one that does not is
/// given up on inside the budget.
pub fn wait_for_finish(
    mut finished: impl FnMut() -> bool,
    budget: Duration,
    poll: Duration,
) -> bool {
    let started = std::time::Instant::now();
    loop {
        if finished() {
            return true;
        }
        if started.elapsed() >= budget {
            return false;
        }
        std::thread::sleep(poll.min(budget));
    }
}

/// One `SetServiceStatus` the service should report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusTick {
    /// `true` when the process is still flushing (`STOP_PENDING`), `false` for `STOPPED`.
    pub pending: bool,
    /// Checkpoint that must increase with every report, or the SCM assumes no progress.
    pub checkpoint: u32,
    /// How long the SCM should wait before assuming the service is stuck.
    pub wait_hint: Duration,
    /// Exit code to report with `STOPPED`.
    pub exit_code: u32,
}

/// Tracks one shutdown from the control request to `SERVICE_STOPPED`.
///
/// Time is injected (`now_ms`), so the interval rules are tested without sleeping.
#[derive(Debug)]
pub struct ShutdownMonitor {
    reason: StopReason,
    started_ms: u64,
    last_status_ms: u64,
    checkpoint: u32,
    steps: Vec<&'static str>,
    exit_code: u32,
}

impl ShutdownMonitor {
    /// Starts a shutdown at `now_ms`.
    pub fn begin(reason: StopReason, now_ms: u64) -> Self {
        Self {
            reason,
            started_ms: now_ms,
            last_status_ms: now_ms.saturating_sub(CHECKPOINT_INTERVAL.as_millis() as u64),
            checkpoint: 0,
            steps: Vec::new(),
            exit_code: 0,
        }
    }

    /// The reason this shutdown began.
    pub fn reason(&self) -> StopReason {
        self.reason
    }

    /// Re-anchors the monitor when the reason arrives after the worker already started.
    ///
    /// The SCM entry point spawns the detection loop first and learns whether it was a stop, a
    /// shutdown or a preshutdown when the control arrives; the budget must start counting from
    /// that moment, not from the process start (a service that has run for a week must not
    /// look like a flush that is a week over budget).
    pub fn rebase(&mut self, reason: StopReason, now_ms: u64) {
        self.reason = reason;
        self.started_ms = now_ms;
        self.last_status_ms = now_ms.saturating_sub(CHECKPOINT_INTERVAL.as_millis() as u64);
    }

    /// Steps executed so far, in order.
    pub fn steps(&self) -> &[&'static str] {
        &self.steps
    }

    /// Records a flush step. Recording the same step twice is a bug the tests catch; the
    /// second record is ignored so a retry cannot corrupt the report.
    pub fn record(&mut self, step: &'static str) -> bool {
        if self.steps.contains(&step) {
            return false;
        }
        self.steps.push(step);
        true
    }

    /// `true` when every published step has run.
    pub fn complete(&self) -> bool {
        FLUSH_STEPS.iter().all(|step| self.steps.contains(step))
    }

    /// How long the flush has been running.
    pub fn elapsed_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.started_ms)
    }

    /// `true` when the flush has run past its budget.
    pub fn over_budget(&self, now_ms: u64) -> bool {
        self.elapsed_ms(now_ms) >= self.reason.budget().as_millis() as u64
    }

    /// The status to report at `now_ms`, or `None` when it is too early for another one.
    ///
    /// Reporting `STOP_PENDING` with an increasing checkpoint is what tells the SCM "still
    /// working, do not kill me". `None` means "nothing changed since the last report".
    pub fn tick(&mut self, now_ms: u64) -> Option<StatusTick> {
        if !self.reason.needs_flush() {
            return None;
        }
        let interval = CHECKPOINT_INTERVAL.as_millis() as u64;
        if now_ms.saturating_sub(self.last_status_ms) < interval {
            return None;
        }
        self.last_status_ms = now_ms;
        self.checkpoint = self.checkpoint.saturating_add(1);
        Some(StatusTick {
            pending: true,
            checkpoint: self.checkpoint,
            wait_hint: WAIT_HINT,
            exit_code: 0,
        })
    }

    /// The final `SERVICE_STOPPED` status.
    pub fn finish(&mut self, exit_code: u32) -> StatusTick {
        self.exit_code = exit_code;
        StatusTick {
            pending: false,
            checkpoint: self.checkpoint,
            wait_hint: Duration::ZERO,
            exit_code,
        }
    }

    /// Fields for the `shutdown` log line: which of the published steps ran.
    ///
    /// Deliberately clock-free: the loop that records the steps and the SCM thread that
    /// budgets them are different threads with different clocks, and a log line that mixes
    /// them reports a flush time from the wrong origin.
    pub fn report(&self) -> String {
        format!(
            "reason={} steps={}/{} complete={}{}",
            self.reason.name(),
            self.steps.len(),
            FLUSH_STEPS.len(),
            self.complete(),
            if self.complete() {
                String::new()
            } else {
                format!(" missing={:?}", self.missing())
            }
        )
    }

    /// The published steps that have not run (a force-killed flush shows up here).
    pub fn missing(&self) -> Vec<&'static str> {
        FLUSH_STEPS
            .iter()
            .copied()
            .filter(|step| !self.steps.contains(step))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_control_reason_has_a_name_and_a_flush_rule() {
        assert!(StopReason::Stop.needs_flush());
        assert!(StopReason::Shutdown.needs_flush());
        assert!(StopReason::Preshutdown.needs_flush());
        assert!(!StopReason::WorkerFinished.needs_flush());
        assert!(!StopReason::Interrogate.needs_flush());
        assert!(!StopReason::Unsupported.needs_flush());
        assert_eq!(StopReason::Preshutdown.budget(), PRESHUTDOWN_BUDGET);
        assert!(PRESHUTDOWN_BUDGET > STOP_BUDGET);
    }

    #[test]
    fn pending_status_is_reported_while_the_flush_runs_and_the_checkpoint_advances() {
        let mut monitor = ShutdownMonitor::begin(StopReason::Stop, 0);
        assert_eq!(monitor.tick(500), None, "one status per interval at most");

        let first = monitor.tick(2_000).expect("a pending tick");
        assert!(first.pending);
        assert_eq!(first.checkpoint, 1);
        assert_eq!(first.wait_hint, WAIT_HINT);

        assert_eq!(monitor.tick(3_000), None);
        let second = monitor.tick(4_000).expect("the next tick");
        assert_eq!(
            second.checkpoint, 2,
            "an unchanged checkpoint is read as 'stuck'"
        );
    }

    #[test]
    fn the_budget_starts_when_the_reason_arrives_not_when_the_process_started() {
        // A service that has been up for a week: the monitor is created with the loop, the
        // control arrives much later.
        let week_ms = 7 * 24 * 3_600_000u64;
        let mut monitor = ShutdownMonitor::begin(StopReason::Stop, 0);
        assert!(
            monitor.over_budget(week_ms),
            "before the control, nothing to wait for"
        );
        monitor.rebase(StopReason::Preshutdown, week_ms);
        assert!(!monitor.over_budget(week_ms));
        assert_eq!(monitor.reason(), StopReason::Preshutdown);
        assert!(
            monitor.tick(week_ms).is_some(),
            "a pending status is due at once"
        );
        assert_eq!(
            monitor.elapsed_ms(week_ms + 1_000),
            1_000,
            "the flush clock starts at the control"
        );
    }

    #[test]
    fn a_worker_that_ended_by_itself_needs_no_pending_ticks() {
        let mut monitor = ShutdownMonitor::begin(StopReason::WorkerFinished, 0);
        assert_eq!(monitor.tick(10_000), None);
        let final_status = monitor.finish(0);
        assert!(!final_status.pending);
        assert_eq!(final_status.exit_code, 0);
        assert_eq!(final_status.wait_hint, Duration::ZERO);
    }

    #[test]
    fn the_flush_steps_are_the_published_ones_in_the_published_order() {
        let mut monitor = ShutdownMonitor::begin(StopReason::Preshutdown, 0);
        for step in FLUSH_STEPS {
            assert!(monitor.record(step), "{step}");
        }
        assert!(monitor.complete());
        assert_eq!(monitor.steps(), FLUSH_STEPS);
        // Recorded once only: a retry cannot make the report claim two resumes.
        assert!(!monitor.record("stop_decoys"));
        assert_eq!(monitor.steps().len(), FLUSH_STEPS.len());
    }

    #[test]
    fn the_lock_is_released_after_the_frozen_processes_are_resumed() {
        // The order inside FLUSH_STEPS is the contract; if it changes, the restart path
        // changes with it.
        let resume = position("lift_isolation_and_resume_frozen");
        let lock = position("release_instance_lock");
        let pipe = position("stop_pipe_server");
        assert!(resume < lock, "resume before the lock goes");
        assert!(
            lock < pipe,
            "a restarting copy must not be refused until the pipe is down"
        );
    }

    fn position(step: &str) -> usize {
        FLUSH_STEPS
            .iter()
            .position(|candidate| *candidate == step)
            .unwrap_or_else(|| panic!("{step} is not a flush step"))
    }

    #[test]
    fn an_incomplete_flush_is_reported_as_incomplete() {
        let mut monitor = ShutdownMonitor::begin(StopReason::Stop, 1_000);
        monitor.record("stop_new_work");
        monitor.record("lift_isolation_and_resume_frozen");
        assert!(!monitor.complete());
        let summary = monitor.report();
        assert!(summary.contains("reason=stop"), "{summary}");
        assert!(summary.contains("steps=2/7"), "{summary}");
        assert!(summary.contains("complete=false"), "{summary}");
        assert!(
            summary.contains("stop_decoys"),
            "the report names what did not run: {summary}"
        );
        assert_eq!(monitor.missing().len(), FLUSH_STEPS.len() - 2);
    }

    #[test]
    fn a_flush_that_runs_too_long_is_flagged_so_the_service_stops_waiting() {
        let monitor = ShutdownMonitor::begin(StopReason::Stop, 0);
        let budget = STOP_BUDGET.as_millis() as u64;
        assert!(!monitor.over_budget(budget - 1));
        assert!(monitor.over_budget(budget));
        let preshutdown = ShutdownMonitor::begin(StopReason::Preshutdown, 0);
        assert!(!preshutdown.over_budget(budget), "preshutdown gets longer");
        assert!(preshutdown.over_budget(PRESHUTDOWN_BUDGET.as_millis() as u64));
    }

    #[test]
    fn a_worker_that_finishes_is_noticed_within_one_poll() {
        let looks = std::sync::atomic::AtomicUsize::new(0);
        let finished = wait_for_finish(
            || looks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2,
            Duration::from_secs(5),
            Duration::from_millis(1),
        );
        assert!(finished);
        assert_eq!(looks.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[test]
    fn a_worker_that_never_finishes_is_given_up_on_inside_the_budget() {
        // The case that used to hang the service for ever: `join()` after the budget ran out.
        let started = std::time::Instant::now();
        let finished = wait_for_finish(
            || false,
            Duration::from_millis(150),
            Duration::from_millis(5),
        );
        assert!(!finished);
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(150) && waited < Duration::from_secs(2),
            "the wait must end at its budget: {waited:?}"
        );
    }

    #[test]
    fn the_join_grace_is_shorter_than_every_flush_budget() {
        // The grace is what runs *after* the budget: it must not be able to turn a bounded stop
        // into an unbounded one.
        assert!(WORKER_JOIN_GRACE < STOP_BUDGET);
        assert!(WORKER_JOIN_GRACE < SHUTDOWN_BUDGET);
        assert!(WORKER_JOIN_GRACE < PRESHUTDOWN_BUDGET);
        assert!(WORKER_JOIN_POLL < WORKER_JOIN_GRACE);
        assert_ne!(EXIT_FLUSH_OVER_BUDGET, 0, "a clean stop stays exit 0");
    }
}
