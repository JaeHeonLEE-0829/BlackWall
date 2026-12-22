//! The bridge between the IPC pipe and the detection runtime.
//!
//! The detection loop and the named-pipe server run on different threads but share one
//! [`Runtime`]: the loop appends file events, the pipe server executes the user's
//! decisions. Both go through [`ServiceState`], which owns the runtime behind a mutex and
//! is the only place that combines
//!
//! 1. [`crate::authz`] — the client must hold an elevated token,
//! 2. [`Runtime::dispatch`] — the actual resume / terminate / isolate work,
//! 3. the audit log line (`user_action action=.. privilege=.. accepted=.. detail=..`).
//!
//! Keeping the three together means a new IPC entry point cannot accidentally skip the
//! authorization step: the pipe server only ever gets an [`ActionDispatcher`].
//!
//! The type is generic over [`ProcessControl`] / [`NetworkIsolator`] so the whole path —
//! pipe request → authorization → `NtResumeProcess` → `ActionResult` — is unit tested on
//! Linux with the mocks.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use blackwall_core::ipc::{ActionResult, StatusSnapshot, UserAction};
use blackwall_core::scorer::Signal;
use blackwall_core::traits::{FileEvent, NetworkIsolator, ProcessControl, ProcessId};

use crate::authz::{self, ClientPrivilege};
use crate::logging::Logger;
use crate::runtime::{EventVerdict, IntelVerdict, Runtime, StateStats};

/// What the pipe server may ask of the service.
pub trait ActionDispatcher: Send + Sync {
    /// Current status snapshot.
    fn status(&self, now_ms: u64) -> StatusSnapshot;

    /// Authorizes and executes one user decision, returning the reply for the client.
    fn dispatch(
        &self,
        action: &UserAction,
        privilege: ClientPrivilege,
        now_ms: u64,
    ) -> ActionResult;
}

/// Shared service state: runtime + logger + immutable start-up metadata.
pub struct ServiceState<C: ProcessControl + Send, N: NetworkIsolator + Send> {
    runtime: Mutex<Runtime<C, N>>,
    logger: Arc<Logger>,
    service_version: String,
    watch_dirs: Vec<PathBuf>,
    started: Instant,
    allowlist_path: Option<PathBuf>,
    /// Written while the host is isolated so a crash is visible after a restart.
    isolation_marker: Option<crate::isolation::IsolationMarker>,
    /// `true` only while a marker this service wrote is on disk. A marker that could not be
    /// written must not read as "cleared externally": that would lift the isolation.
    marker_written: AtomicBool,
}

impl<C: ProcessControl + Send, N: NetworkIsolator + Send> ServiceState<C, N> {
    /// Wraps `runtime` for sharing between the detection loop and the pipe server.
    pub fn new(
        runtime: Runtime<C, N>,
        logger: Arc<Logger>,
        watch_dirs: Vec<PathBuf>,
        started: Instant,
    ) -> Self {
        let allowlist_path = runtime.allowlist().path().map(PathBuf::from);
        Self {
            runtime: Mutex::new(runtime),
            logger,
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            watch_dirs,
            started,
            allowlist_path,
            isolation_marker: None,
            marker_written: AtomicBool::new(false),
        }
    }

    /// Attaches the host-isolation marker, so `HostIsolate` / `HostUnisolate` leave a record
    /// on disk (`isolation.rs`) and a shutdown that lifts isolation erases it.
    pub fn with_isolation_marker(mut self, marker: crate::isolation::IsolationMarker) -> Self {
        self.isolation_marker = Some(marker);
        self
    }

    /// Lifts isolation if the marker disappeared underneath us (someone ran `--unisolate`).
    ///
    /// Returns `true` when isolation was reconciled, so the caller can log exactly once.
    pub fn reconcile_isolation(&self, now_ms: u64) -> bool {
        let Some(marker) = self.isolation_marker.as_ref() else {
            return false;
        };
        let isolated = self.status(now_ms).host_isolated;
        if isolated && self.marker_written.load(Ordering::Relaxed) && !marker.exists() {
            match self.runtime.lock() {
                Ok(mut runtime) => {
                    let outcome = runtime.unisolate_host();
                    if outcome.accepted {
                        self.marker_written.store(false, Ordering::Relaxed);
                    }
                    self.logger.warn(
                        "isolation_reconciled",
                        &[
                            ("reason", "marker_cleared_externally".to_string()),
                            ("detail", outcome.detail.clone()),
                        ],
                    );
                    outcome.accepted
                }
                Err(_) => false,
            }
        } else {
            false
        }
    }

    /// Allowlist file in use, when the runtime has a persistent one.
    pub fn allowlist_path(&self) -> Option<&std::path::Path> {
        self.allowlist_path.as_deref()
    }

    /// Periodic bounded-state housekeeping (hardening wave 6).
    ///
    /// Called by the detection loop every 30 s: sweeps expired PID decisions, drops frozen
    /// records whose process is gone, trims every capped collection and purges expired
    /// scoring windows. Returns the sizes so the caller can log a flat line instead of
    /// discovering a leak by watching the process in Task Manager.
    pub fn prune_stale(&self, now_ms: u64) -> Option<StateStats> {
        match self.runtime.lock() {
            Ok(mut runtime) => Some(runtime.prune_stale(now_ms)),
            Err(_) => None,
        }
    }

    /// Takes the last allowlist digest mismatch so it is logged exactly once.
    pub fn take_allowlist_mismatch(&self) -> Option<crate::allowlist::MismatchNotice> {
        match self.runtime.lock() {
            Ok(runtime) => runtime.allowlist().take_mismatch_notice(),
            Err(_) => None,
        }
    }

    /// Takes the last backwards clock step the scorer absorbed, so it is logged once.
    ///
    /// The ten-second scoring window is measured against the wall clock, so a clock that is
    /// set back holds every recorded window open (wave 21). What the scorer dropped to close it
    /// is a fact about the machine that no other line would show.
    pub fn take_clock_rewind(&self) -> Option<blackwall_core::scorer::ClockRewind> {
        match self.runtime.lock() {
            Ok(mut runtime) => runtime.take_clock_rewind(),
            Err(_) => None,
        }
    }

    /// Takes the queued unauthorized edits of `allowlist.json` so each is logged exactly once.
    ///
    /// The store queues them from both paths that read the file — the detection fast path and
    /// a status poll — so whichever runs first reports; the other finds an empty queue.
    pub fn take_allowlist_tamper(&self) -> Vec<crate::allowlist::TamperEvent> {
        match self.runtime.lock() {
            Ok(runtime) => runtime.allowlist().take_tamper_notices(),
            Err(_) => Vec::new(),
        }
    }

    /// Feeds one file event into the detector (detection loop side).
    pub fn on_file_event(&self, event: &FileEvent, now_ms: u64) -> EventVerdict {
        match self.runtime.lock() {
            Ok(mut runtime) => runtime.on_file_event(event, now_ms),
            Err(_) => {
                self.logger.error(
                    "runtime_poisoned",
                    &[("stage", "on_file_event".to_string())],
                );
                EventVerdict::Ignored("runtime_poisoned")
            }
        }
    }

    /// Phase 4: records a process start in the runtime's lineage table (ETW `ProcessStart`).
    pub fn note_process(
        &self,
        pid: u32,
        parent_pid: u32,
        create_time_100ns: u64,
        image: Option<&std::path::Path>,
        now_ms: u64,
    ) -> Option<blackwall_core::lineage::ProcessKey> {
        match self.runtime.lock() {
            Ok(mut runtime) => {
                Some(runtime.note_process(pid, parent_pid, create_time_100ns, image, now_ms))
            }
            Err(_) => None,
        }
    }

    /// Phase 4: forgets a process that exited (ETW `ProcessStop`).
    pub fn note_process_exit(&self, pid: u32) {
        if let Ok(mut runtime) = self.runtime.lock() {
            runtime.note_process_exit(pid);
        }
    }

    /// Phase 4 (Task 4-3): one data-read open from ETW (Gate 1).
    pub fn on_read_open(
        &self,
        pid: blackwall_core::traits::ProcessId,
        path: &std::path::Path,
        now_ms: u64,
    ) -> Option<EventVerdict> {
        match self.runtime.lock() {
            Ok(mut runtime) => runtime.note_read_open(pid, path, now_ms),
            Err(_) => None,
        }
    }

    /// Phase 4 (Task 4-4): ETW write-attributed event for the magic-header guard.
    pub fn on_write_event(
        &self,
        pid: blackwall_core::traits::ProcessId,
        path: &std::path::Path,
        now_ms: u64,
    ) -> Option<EventVerdict> {
        match self.runtime.lock() {
            Ok(mut runtime) => runtime.note_file_write_event(pid, path, now_ms),
            Err(_) => None,
        }
    }

    /// Phase 4 (Task 4-3): periodic Gate 2 sweep over `ExfilSuspect` trees.
    pub fn check_exfil_suspects(&self, now_ms: u64) -> Vec<EventVerdict> {
        match self.runtime.lock() {
            Ok(mut runtime) => runtime.check_exfil_suspects(now_ms),
            Err(_) => Vec::new(),
        }
    }

    /// Feeds one behavioural signal from the ETW consumer into the detector.
    /// Feeds one ordinary file event to the weak-signal guard (renames and canary touches).
    ///
    /// Never fails loudly: a poisoned lock means the runtime is gone, and the caller's next
    /// call reports that. The burst signal, when it fires, is the only scored outcome.
    pub fn note_file_activity(&self, event: &FileEvent, now_ms: u64) -> Option<EventVerdict> {
        let mut runtime = self.runtime.lock().ok()?;
        runtime.note_file_activity(event, now_ms)
    }

    pub fn on_signal(
        &self,
        pid: ProcessId,
        image: &std::path::Path,
        signal: Signal,
        now_ms: u64,
    ) -> EventVerdict {
        match self.runtime.lock() {
            Ok(mut runtime) => runtime.on_signal(pid, image, signal, now_ms),
            Err(_) => {
                self.logger
                    .error("runtime_poisoned", &[("stage", "on_signal".to_string())]);
                EventVerdict::Ignored("runtime_poisoned")
            }
        }
    }

    /// Feeds a decoy-watchdog kill attempt into the detector.
    pub fn on_watchdog_kill(
        &self,
        pid: ProcessId,
        image: &std::path::Path,
        now_ms: u64,
    ) -> EventVerdict {
        match self.runtime.lock() {
            Ok(mut runtime) => runtime.on_watchdog_kill(pid, image, now_ms),
            Err(_) => {
                self.logger.error(
                    "runtime_poisoned",
                    &[("stage", "on_watchdog_kill".to_string())],
                );
                EventVerdict::Ignored("runtime_poisoned")
            }
        }
    }

    /// Evaluates one started binary against the intelligence layer.
    pub fn on_binary(&self, pid: ProcessId, image: &std::path::Path, now_ms: u64) -> IntelVerdict {
        match self.runtime.lock() {
            Ok(mut runtime) => runtime.on_binary(pid, image, now_ms),
            Err(_) => {
                self.logger
                    .error("runtime_poisoned", &[("stage", "on_binary".to_string())]);
                IntelVerdict::Ignored("runtime_poisoned")
            }
        }
    }

    /// Resumes everything still frozen and returns the resumed PIDs (shutdown side).
    pub fn shutdown(&self) -> Vec<u32> {
        // Isolation is lifted before the process exits, so a clean stop never depends on the
        // WFP session being torn down by handle closure alone.
        if let Some(marker) = self.isolation_marker.as_ref() {
            if let Ok(mut runtime) = self.runtime.lock() {
                let _ = runtime.unisolate_host();
            }
            match marker.clear() {
                Ok(true) => self.logger.info(
                    "isolation_marker_cleared",
                    &[("reason", "shutdown".to_string())],
                ),
                Ok(false) => {}
                Err(err) => self.logger.warn(
                    "isolation_marker_clear_failed",
                    &[("detail", err.to_string())],
                ),
            }
        }
        match self.runtime.lock() {
            Ok(mut runtime) => runtime.shutdown(),
            Err(_) => {
                self.logger
                    .error("runtime_poisoned", &[("stage", "shutdown".to_string())]);
                Vec::new()
            }
        }
    }

    /// Number of events the fast path has dropped so far (reported at shutdown).
    pub fn ignored_events(&self) -> u64 {
        self.runtime
            .lock()
            .map(|runtime| runtime.ignored_events())
            .unwrap_or(0)
    }

    /// Adopts an external edit of `allowlist.json` and says so in the log.
    ///
    /// The runtime's lock is taken only to clone the store's `Arc`: the file is read outside
    /// it, so a slow disk can never stall the detection loop behind a status request.
    fn refresh_allowlist(&self, now_ms: u64) {
        let allowlist = match self.runtime.lock() {
            Ok(runtime) => runtime.allowlist().clone(),
            Err(_) => return,
        };
        // The detection fast path reads the file too, and whichever reader gets there first
        // adopts the edit. What the fast path adopted since the last status read is logged
        // here, before this read's own report, so the log keeps the order of the edits.
        let own = allowlist.refresh_if_changed(now_ms);
        let reports = allowlist.take_reload_notices().into_iter().chain(own);
        for report in reports {
            let fields = vec![
                ("entries", report.entries.to_string()),
                ("added", report.added.to_string()),
                ("removed", report.removed.to_string()),
                ("reloads", allowlist.reload_count().to_string()),
            ];
            match &report.error {
                Some(error) => {
                    let mut fields = fields;
                    fields.push(("error", error.clone()));
                    self.logger.warn("allowlist_reload_failed", &fields);
                }
                None if report.changed() => self.logger.info("allowlist_reloaded", &fields),
                None => {}
            }
        }
        // Drained even when the reload was throttled: the detection fast path reads the file
        // too, and an event it queued between two polls must not wait for a change.
        self.log_allowlist_tamper(&allowlist);
    }

    /// Logs the queued unauthorized edits of `allowlist.json`, once each.
    ///
    /// An edit this service did not make is a warning, not an audit line (wave 19): a changed
    /// digest is how a replaced binary inherits a decision the user gave another one, and an
    /// added entry without a digest skips the detector for whatever is at that path.
    fn log_allowlist_tamper(&self, allowlist: &crate::allowlist::AllowlistStore) {
        for event in allowlist.take_tamper_notices() {
            let short = |digest: &Option<String>| -> String {
                digest
                    .as_deref()
                    .map(|value| value.chars().take(16).collect::<String>())
                    .unwrap_or_else(|| "absent".to_string())
            };
            self.logger.warn(
                "allowlist_external_tamper",
                &[
                    ("kind", event.kind.code().to_string()),
                    ("path", event.image_path.clone()),
                    ("recorded", short(&event.recorded_sha256)),
                    ("found", short(&event.found_sha256)),
                    ("reverted", event.reverted.to_string()),
                    ("entries", allowlist.len().to_string()),
                    ("tampers", allowlist.tamper_count().to_string()),
                    (
                        "remediation",
                        "this file is written by the service and by `--allowlist-remove` only. \
                         A changed digest was put back, so the other binary stays blocked; an \
                         added entry is in force but was not a decision made here — review it \
                         with --doctor and drop it with `--allowlist-remove` if it is not yours."
                            .to_string(),
                    ),
                ],
            );
        }
    }
}

impl<C: ProcessControl + Send, N: NetworkIsolator + Send> ActionDispatcher for ServiceState<C, N> {
    fn status(&self, now_ms: u64) -> StatusSnapshot {
        // A status read is also the moment to notice that somebody edited `allowlist.json`
        // (hardening wave 17): the tray polls this every two seconds, so a removal made in the
        // dashboard reaches the running service without a restart — and without waiting for a
        // file event in a folder that happens to be idle. The work is one `metadata()`.
        self.refresh_allowlist(now_ms);
        let uptime = self.started.elapsed().as_secs();
        match self.runtime.lock() {
            Ok(runtime) => {
                runtime.status_snapshot(&self.service_version, uptime, &self.watch_dirs, now_ms)
            }
            Err(_) => StatusSnapshot {
                protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
                service_version: self.service_version.clone(),
                protected: false,
                host_isolated: false,
                uptime_secs: uptime,
                frozen_processes: Vec::new(),
                active_alerts: 0,
                watched_directories: self
                    .watch_dirs
                    .iter()
                    .map(|dir| dir.display().to_string())
                    .collect(),
                captured_at_ms: now_ms,
                frozen_truncated: 0,
            },
        }
    }

    fn dispatch(
        &self,
        action: &UserAction,
        privilege: ClientPrivilege,
        now_ms: u64,
    ) -> ActionResult {
        let pid = action.target_pid();

        if let Err(denial) = authz::authorize(action, privilege) {
            self.logger.warn(
                "user_action_denied",
                &[
                    ("action", action.name().to_string()),
                    ("pid", pid.map(|pid| pid.to_string()).unwrap_or_default()),
                    ("privilege", privilege.name().to_string()),
                    ("reason", denial.detail().to_string()),
                ],
            );
            return ActionResult::new(action, pid, false, denial.detail(), now_ms);
        }

        let started = Instant::now();
        let outcome = match self.runtime.lock() {
            Ok(mut runtime) => runtime.dispatch(action, now_ms),
            Err(_) => {
                self.logger
                    .error("runtime_poisoned", &[("stage", "dispatch".to_string())]);
                return ActionResult::new(action, pid, false, "runtime_poisoned", now_ms);
            }
        };

        self.record_isolation(action, &outcome, now_ms);

        let elapsed_ms = started.elapsed().as_millis() as u64;
        let fields = [
            ("action", outcome.action.clone()),
            ("pid", pid.map(|pid| pid.to_string()).unwrap_or_default()),
            ("privilege", privilege.name().to_string()),
            ("accepted", outcome.accepted.to_string()),
            ("detail", outcome.detail.clone()),
            ("elapsed_ms", elapsed_ms.to_string()),
        ];
        if outcome.accepted {
            self.logger.info("user_action", &fields);
        } else {
            self.logger.warn("user_action_failed", &fields);
        }

        ActionResult::new(action, pid, outcome.accepted, outcome.detail, now_ms)
    }
}

impl<C: ProcessControl + Send, N: NetworkIsolator + Send> ServiceState<C, N> {
    /// Writes or erases the isolation marker after a host-wide action.
    fn record_isolation(
        &self,
        action: &UserAction,
        outcome: &crate::runtime::ActionOutcome,
        now_ms: u64,
    ) {
        let Some(marker) = self.isolation_marker.as_ref() else {
            return;
        };
        match action {
            UserAction::HostIsolate { reason } if outcome.accepted => {
                let state = crate::isolation::IsolationState::engaged(
                    reason.as_deref().unwrap_or("host isolation requested"),
                    "tray",
                    crate::wfp::host_isolation_specs().len(),
                    now_ms,
                );
                match marker.write(&state) {
                    Ok(()) => self.marker_written.store(true, Ordering::Relaxed),
                    Err(err) => self.logger.warn(
                        "isolation_marker_write_failed",
                        &[("detail", err.to_string())],
                    ),
                }
            }
            UserAction::HostUnisolate if outcome.accepted => {
                self.marker_written.store(false, Ordering::Relaxed);
                if let Err(err) = marker.clear() {
                    self.logger.warn(
                        "isolation_marker_clear_failed",
                        &[("detail", err.to_string())],
                    );
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use blackwall_core::traits::{
        CallLog, FileAction, MockNetworkIsolator, MockProcessControl, PlatformCall, ProcessId,
        ProcessInfo,
    };

    use crate::allowlist::AllowlistStore;
    use crate::runtime::{NoFastPathFilter, RuntimeConfig};

    fn state(
        name: &str,
    ) -> (
        ServiceState<MockProcessControl, MockNetworkIsolator>,
        CallLog,
    ) {
        let dir = std::env::temp_dir().join(format!(
            "bw_state_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let image = dir.join("sim.exe");
        std::fs::write(&image, b"MZ-state-test").expect("image");

        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.set_tree(vec![ProcessInfo::root(4242, image, 1)]);
        let isolator = MockNetworkIsolator::with_log(log.clone());

        let mut runtime = Runtime::new(
            RuntimeConfig::new(dir.clone()),
            control,
            isolator,
            Box::new(NoFastPathFilter),
        );
        runtime.set_allowlist(Arc::new(AllowlistStore::load(Some(
            dir.join("allowlist.json"),
        ))));

        let logger = Arc::new(Logger::new(None, false).expect("logger"));
        let state = ServiceState::new(runtime, logger, vec![dir], Instant::now());
        (state, log)
    }

    fn canary(pid: u32) -> FileEvent {
        FileEvent {
            path: PathBuf::from("sandbox/!00_bw_canary_01.docx"),
            action: FileAction::Modified,
            at_ms: 1_000,
            pid: Some(ProcessId(pid)),
            old_path: None,
        }
    }

    #[test]
    fn an_unelevated_client_cannot_resume_a_frozen_process() {
        let (state, _log) = state("denied");
        assert!(matches!(
            state.on_file_event(&canary(4242), 1_000),
            EventVerdict::Frozen(_)
        ));

        let action = UserAction::FalsePositiveResume {
            pid: 4242,
            add_to_whitelist: true,
            note: None,
        };
        let reply = state.dispatch(&action, ClientPrivilege::StandardUser, 2_000);
        assert!(!reply.accepted);
        assert_eq!(reply.detail, "elevation_required");
        // The process is still frozen: a denied request must change nothing.
        assert_eq!(state.status(2_100).frozen_processes.len(), 1);
    }

    #[test]
    fn an_elevated_client_resumes_unblocks_and_allowlists() {
        let (state, log) = state("granted");
        assert!(matches!(
            state.on_file_event(&canary(4242), 1_000),
            EventVerdict::Frozen(_)
        ));

        let action = UserAction::FalsePositiveResume {
            pid: 4242,
            add_to_whitelist: true,
            note: Some("signed backup agent".to_string()),
        };
        let reply = state.dispatch(&action, ClientPrivilege::Elevated, 2_000);

        assert!(reply.accepted, "detail: {}", reply.detail);
        assert_eq!(reply.action, "false_positive_resume");
        assert_eq!(reply.pid, Some(4242));
        assert!(reply.detail.contains("resume:4242:ok"), "{}", reply.detail);
        assert!(reply.detail.contains("allowlist:1"), "{}", reply.detail);

        let calls = log.calls();
        assert_eq!(
            &calls[calls.len() - 2..],
            &[
                PlatformCall::Resume(ProcessId(4242)),
                PlatformCall::UnblockProcess(ProcessId(4242)),
            ]
        );

        let status = state.status(2_500);
        assert!(status.frozen_processes.is_empty());
        let allowlist = state
            .allowlist_path()
            .expect("allowlist path")
            .to_path_buf();
        assert!(allowlist.is_file(), "the decision must be persisted");
    }

    #[test]
    fn an_elevated_client_can_terminate_on_request() {
        let (state, log) = state("terminate");
        state.on_file_event(&canary(4242), 1_000);

        let reply = state.dispatch(
            &UserAction::Terminate {
                pid: 4242,
                group_id: Some(4242),
            },
            ClientPrivilege::Elevated,
            2_000,
        );
        assert!(reply.accepted, "detail: {}", reply.detail);
        assert!(log
            .calls()
            .iter()
            .any(|call| matches!(call, PlatformCall::Terminate(ProcessId(4242)))));
    }

    #[test]
    fn host_actions_toggle_the_reported_state() {
        let (state, _log) = state("host");

        let isolated = state.dispatch(
            &UserAction::HostIsolate {
                reason: Some("test".to_string()),
            },
            ClientPrivilege::Elevated,
            1_000,
        );
        assert!(isolated.accepted);
        assert!(state.status(1_100).host_isolated);

        let lifted = state.dispatch(&UserAction::HostUnisolate, ClientPrivilege::Elevated, 2_000);
        assert!(lifted.accepted);
        assert!(!state.status(2_100).host_isolated);
    }

    #[test]
    fn only_a_marker_this_service_wrote_can_lift_the_isolation_by_disappearing() {
        let isolate = UserAction::HostIsolate {
            reason: Some("test".to_string()),
        };
        let base = std::env::temp_dir().join(format!("bw_marker_{}", std::process::id()));
        std::fs::create_dir_all(&base).expect("dir");

        // The marker's parent is a regular file, so the write fails: isolation must stay.
        let blocker = base.join("blocker");
        std::fs::write(&blocker, b"not a directory").expect("blocker");
        let (state, _log) = state("marker_unwritable");
        let state = state.with_isolation_marker(crate::isolation::IsolationMarker::at(
            blocker.join("isolation.json"),
        ));
        assert!(
            state
                .dispatch(&isolate, ClientPrivilege::Elevated, 1_000)
                .accepted
        );
        assert!(!state.reconcile_isolation(1_100));
        assert!(state.status(1_200).host_isolated);

        // A marker that was written and then removed (`--unisolate`) still lifts it.
        let path = base.join("isolation.json");
        let (state, _log) = self::state("marker_removed");
        let state =
            state.with_isolation_marker(crate::isolation::IsolationMarker::at(path.clone()));
        assert!(
            state
                .dispatch(&isolate, ClientPrivilege::Elevated, 2_000)
                .accepted
        );
        assert!(path.is_file());
        std::fs::remove_file(&path).expect("remove marker");
        assert!(state.reconcile_isolation(2_100));
        assert!(!state.status(2_200).host_isolated);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_unknown_privilege_fails_closed_like_a_standard_user() {
        let (state, _log) = state("unknown");
        let reply = state.dispatch(&UserAction::HostUnisolate, ClientPrivilege::Unknown, 1);
        assert!(!reply.accepted);
        assert_eq!(reply.detail, "elevation_required");
        assert!(!state.status(2).host_isolated);
    }

    #[test]
    fn status_reports_the_watched_directories_and_version() {
        let (state, _log) = state("status");
        let status = state.status(1_234);
        assert_eq!(status.service_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(status.watched_directories.len(), 1);
        assert_eq!(
            status.protocol_version,
            blackwall_core::ipc::PROTOCOL_VERSION
        );
        assert!(status.protected);
        assert_eq!(status.captured_at_ms, 1_234);
    }
}
