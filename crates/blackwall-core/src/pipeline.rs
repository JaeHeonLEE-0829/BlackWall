//! Responder pipeline: suspend → isolate → dump, in that order.
//!
//! This is the Phase 1 response contract from `AGENTS.md`: a critical score never
//! calls `TerminateProcess`. Instead the pipeline
//!
//! 1. enumerates the process tree and suspends every process in it
//!    (`NtSuspendProcess`), keeping RAM and the encryption keys intact,
//! 2. blocks the process image's outbound traffic (`WFP`, best effort even when the
//!    suspend failed), and
//! 3. writes `fast_rw_dump.bin` for the root process into a quarantine directory when
//!    the process really is suspended.
//!
//! Because the OS work is behind [`ProcessControl`] / [`NetworkIsolator`], the whole
//! sequence is verified on Linux with mocks (see the tests), which is the Phase 1 DoD
//! "Mock pipeline: detect → freeze → isolate → dump order".

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::ipc::AlertEvent;
use crate::traits::{DumpReport, NetworkIsolator, OsError, ProcessControl, ProcessId, ProcessInfo};

/// Depth limit when walking the process tree.
pub const MAX_TREE_DEPTH: u8 = 8;
/// File name the responder expects inside a quarantine directory.
pub const FAST_DUMP_FILE: &str = "fast_rw_dump.bin";

/// One step of a response, in execution order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseStep {
    /// Process tree (`root` first) that will be suspended.
    TreeDiscovered { pids: Vec<u32> },
    /// One process was suspended (or the attempt failed).
    Suspend { pid: u32, ok: bool },
    /// Outbound traffic was blocked for the process image.
    IsolateNetwork { pid: u32, ok: bool },
    /// Dump written to disk.
    Dump { pid: u32, path: PathBuf, bytes: u64 },
    /// The dump was skipped because the process is still running.
    DumpSkipped { pid: u32, reason: &'static str },
    /// A stage failed; the response continued with the remaining safe stages.
    Failed { stage: &'static str, detail: String },
}

/// Where one response spent its time, in milliseconds.
///
/// Two of these numbers answer different questions and the difference matters (issue #17,
/// `KH-185`):
///
/// * [`Self::freeze_latency_ms`] — detection to `NtSuspendProcess` completion: the moment the
///   program that was encrypting stops. This is the TDD's `< 150 ms` criterion.
/// * [`Self::total_ms`] — the whole responder, including the WFP block and the RAM dump that
///   *follow* the freeze. A 688 KB dump makes this larger without making the freeze slower,
///   so a budget that only knew one number could not tell the two apart.
///
/// The per-stage fields exist so `incident.json` says **which** stage was slow instead of
/// leaving one 240 ms to be guessed at.
///
/// Every field is measured from the responder's entry, one instruction after the score
/// reached Critical, so the gaps the caller spends before calling `respond` (map pruning, the
/// alert build) are not in here. `Runtime` records that gap separately. A stage that did not
/// run (no dump when the suspend failed) stays 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseTimings {
    /// Process-tree enumeration (`CreateToolhelp32Snapshot` + the walk).
    pub tree_expand_ms: u64,
    /// Every `NtSuspendProcess` call on the tree, in order.
    pub suspend_ms: u64,
    /// Detection → freeze: tree enumeration + suspends.
    pub freeze_latency_ms: u64,
    /// Installing the WFP block for the root image.
    pub isolate_ms: u64,
    /// Creating the quarantine folder.
    pub quarantine_ms: u64,
    /// Writing `fast_rw_dump.bin`.
    pub dump_ms: u64,
    /// Everything above, i.e. what `incident.json` calls `latency_ms`.
    pub total_ms: u64,
}

impl ResponseTimings {
    /// One-line, greppable summary for the service log and the incident report.
    pub fn summary(&self) -> String {
        format!(
            "tree={} suspend={} freeze={} isolate={} quarantine={} dump={} total={}",
            self.tree_expand_ms,
            self.suspend_ms,
            self.freeze_latency_ms,
            self.isolate_ms,
            self.quarantine_ms,
            self.dump_ms,
            self.total_ms
        )
    }
}

/// One process of the frozen tree, as written into `incident.json` (`frozen_lineage[]`).
///
/// Phase 4 (brief v4.4 §1 Task 4-1.4): the incident keeps its single-PID fields (primary
/// offender) unchanged for older readers and adds this list beside them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenLineageMember {
    /// Process ID.
    pub pid: u32,
    /// Parent process ID, when known.
    pub ppid: Option<u32>,
    /// Creation time in Unix epoch milliseconds (the process start time).
    pub create_time_ms: u64,
    /// Executable path.
    pub image_path: String,
    /// `attack_root` | `primary_offender` | `worker`.
    pub role: String,
}

/// Result of one response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseOutcome {
    /// Steps in the order they happened.
    pub steps: Vec<ResponseStep>,
    /// `true` when the root process is suspended (so RAM and keys are preserved).
    pub fully_frozen: bool,
    /// Dump written for the root process, if any.
    pub dump: Option<DumpReport>,
    /// Quarantine directory used for the dump.
    pub quarantine_dir: Option<PathBuf>,
    /// Errors that did not stop the response.
    pub errors: Vec<String>,
    /// Per-stage durations, including the freeze the TDD's `< 150 ms` is about.
    pub timings: ResponseTimings,
    /// Every process that was really suspended, with its role in the tree (Phase 4).
    pub frozen_lineage: Vec<FrozenLineageMember>,
}

impl ResponseOutcome {
    /// PIDs that were successfully suspended.
    pub fn suspended_pids(&self) -> Vec<u32> {
        self.steps
            .iter()
            .filter_map(|step| match step {
                ResponseStep::Suspend { pid, ok: true } => Some(*pid),
                _ => None,
            })
            .collect()
    }

    /// `true` when the process image's outbound traffic was really blocked (WFP).
    ///
    /// Issue #35: the suspend of a protected process (`NtSuspendProcess` → `0xc0000022`)
    /// can fail while the network block still succeeds. That isolation is a containment the
    /// user has to be able to see and lift, so it is reported on its own rather than being
    /// hidden behind `fully_frozen`.
    pub fn network_isolated(&self) -> bool {
        self.steps
            .iter()
            .any(|step| matches!(step, ResponseStep::IsolateNetwork { ok: true, .. }))
    }

    /// `true` when nothing was suspended **and** the network block is the only containment.
    pub fn isolated_without_freeze(&self) -> bool {
        !self.fully_frozen && self.network_isolated()
    }
}

/// Runs the Phase 1 responder against any [`ProcessControl`] / [`NetworkIsolator`].
#[derive(Debug, Clone)]
pub struct DefenderPipeline<C, N> {
    control: C,
    isolator: N,
    quarantine_root: PathBuf,
}

impl<C: ProcessControl, N: NetworkIsolator> DefenderPipeline<C, N> {
    /// Builds a pipeline that stores quarantine folders under `quarantine_root`.
    pub fn new(control: C, isolator: N, quarantine_root: impl Into<PathBuf>) -> Self {
        Self {
            control,
            isolator,
            quarantine_root: quarantine_root.into(),
        }
    }

    /// Access to the OS layer (e.g. to resume a false positive).
    pub fn control(&self) -> &C {
        &self.control
    }

    /// Access to the network layer.
    pub fn isolator(&self) -> &N {
        &self.isolator
    }

    /// Quarantine root for this pipeline.
    pub fn quarantine_root(&self) -> &Path {
        &self.quarantine_root
    }

    /// Handles a critical alert: suspend the tree, isolate, dump.
    ///
    /// Never terminates anything. Failures are captured in [`ResponseOutcome::errors`]
    /// so the caller can still show the user what happened.
    pub fn respond(&self, alert: &AlertEvent) -> ResponseOutcome {
        let started = Instant::now();
        let root = ProcessId(alert.pid);
        let mut steps = Vec::new();
        let mut errors = Vec::new();

        let tree = match self.control.process_tree(root, MAX_TREE_DEPTH) {
            Ok(tree) if !tree.is_empty() => tree,
            Ok(_) => {
                steps.push(ResponseStep::Failed {
                    stage: "process_tree",
                    detail: "empty process tree".to_string(),
                });
                vec![ProcessInfo::root(alert.pid, alert.image_path.clone(), 0)]
            }
            Err(err) => {
                steps.push(ResponseStep::Failed {
                    stage: "process_tree",
                    detail: err.to_string(),
                });
                errors.push(err.to_string());
                vec![ProcessInfo::root(alert.pid, alert.image_path.clone(), 0)]
            }
        };

        steps.push(ResponseStep::TreeDiscovered {
            pids: tree.iter().map(|info| info.pid.as_u32()).collect(),
        });
        let tree_expand_ms = started.elapsed().as_millis() as u64;

        // The tree root is the Attack Root the freezer resolved upward (tree[0]); the detected
        // process is its descendant. Both are frozen; the Attack Root goes first so the
        // parent's CreateProcess spawn loop is the first thing that stops (Task 4-1.3).
        let attack_root = tree
            .first()
            .map(|info| info.pid)
            .unwrap_or(ProcessId(alert.pid));

        let suspend_started = Instant::now();
        let mut root_suspended = false;
        let mut attempted: HashSet<u32> = HashSet::new();
        let mut suspended: HashSet<u32> = HashSet::new();
        let mut lineage: Vec<FrozenLineageMember> = Vec::new();
        let mut record_member = |info: &ProcessInfo, ok: bool| {
            if !ok {
                return;
            }
            let role = if info.pid == attack_root {
                "attack_root"
            } else if info.pid == root {
                "primary_offender"
            } else {
                "worker"
            };
            lineage.push(FrozenLineageMember {
                pid: info.pid.as_u32(),
                ppid: info.parent.map(|parent| parent.as_u32()),
                create_time_ms: info.start_time_ms,
                image_path: info.image_path.display().to_string(),
                role: role.to_string(),
            });
        };
        // Attack root first, and its descendants only when it is really suspended: children
        // frozen under a root that keeps running (a system image, a protected process) would
        // have no record, so nothing would ever resume them.
        let root_first = tree
            .iter()
            .filter(|info| info.pid == attack_root)
            .chain(tree.iter().filter(|info| info.pid != attack_root));
        for info in root_first {
            if info.pid != attack_root && !root_suspended {
                break;
            }
            attempted.insert(info.pid.as_u32());
            match self.control.suspend(info.pid) {
                Ok(()) => {
                    suspended.insert(info.pid.as_u32());
                    record_member(info, true);
                    steps.push(ResponseStep::Suspend {
                        pid: info.pid.as_u32(),
                        ok: true,
                    });
                    if info.pid == attack_root {
                        root_suspended = true;
                    }
                }
                Err(err) => {
                    steps.push(ResponseStep::Suspend {
                        pid: info.pid.as_u32(),
                        ok: false,
                    });
                    errors.push(err.to_string());
                }
            }
        }

        // Pass 2 (spawn race sweep): re-enumerate right after Pass 1 and freeze any child that
        // was spawned in the few milliseconds while Pass 1 was walking the tree. The second
        // snapshot re-runs the same lineage resolution, so it also catches grandchildren of
        // the Attack Root that did not exist in the first snapshot.
        let mut pass2_count = 0usize;
        if root_suspended {
            if let Ok(refreshed) = self.control.process_tree(attack_root, MAX_TREE_DEPTH) {
                for info in refreshed {
                    if attempted.contains(&info.pid.as_u32()) {
                        continue;
                    }
                    attempted.insert(info.pid.as_u32());
                    match self.control.suspend(info.pid) {
                        Ok(()) => {
                            pass2_count += 1;
                            suspended.insert(info.pid.as_u32());
                            record_member(&info, true);
                            steps.push(ResponseStep::Suspend {
                                pid: info.pid.as_u32(),
                                ok: true,
                            });
                        }
                        Err(err) => {
                            steps.push(ResponseStep::Suspend {
                                pid: info.pid.as_u32(),
                                ok: false,
                            });
                            errors.push(err.to_string());
                        }
                    }
                }
            }
        }
        let suspend_ms = suspend_started.elapsed().as_millis() as u64;
        // The TDD's freeze window ends here: every process of the tree has been suspended (or
        // the attempt failed and the response goes on without it). It is measured from
        // `started`, so the tree enumeration is inside the freeze — the encryption stops when
        // the last `NtSuspendProcess` returns, not earlier.
        let freeze_latency_ms = started.elapsed().as_millis() as u64;

        let image_path = tree
            .iter()
            .find(|info| info.pid == root)
            .map(|info| info.image_path.clone())
            .unwrap_or_else(|| PathBuf::from(&alert.image_path));

        let isolate_started = Instant::now();
        match self.isolator.block_process(root, &image_path) {
            Ok(()) => steps.push(ResponseStep::IsolateNetwork {
                pid: alert.pid,
                ok: true,
            }),
            Err(err) => {
                steps.push(ResponseStep::IsolateNetwork {
                    pid: alert.pid,
                    ok: false,
                });
                errors.push(err.to_string());
            }
        }
        let isolate_ms = isolate_started.elapsed().as_millis() as u64;
        // Issue #35: a suspend that failed (`0xc0000022` on a protected game process) left
        // the WFP block as the only containment, and the quarantine folder used to exist only
        // `if root_suspended` — so no `incident.json`, nothing the tray could list and no
        // `[오탐: 재개]` to lift the block without a service restart. The record of the response
        // follows the containment: a network block that really landed gets its own incident
        // folder (with no dump — the process is still running).
        let isolated = steps.iter().any(|step| {
            matches!(
                step,
                ResponseStep::IsolateNetwork { pid, ok: true } if *pid == alert.pid
            )
        });

        let mut dump = None;
        let mut quarantine_dir = None;
        let mut quarantine_ms = 0u64;
        let mut dump_ms = 0u64;
        if root_suspended || isolated {
            let dir = self
                .quarantine_root
                .join(format!("{}_{}", alert.detected_at_ms, alert.pid));
            // The folder comes before the dump (hardening wave 19). A program that was frozen is a
            // fact about the user's machine whether or not its memory could still be read — a
            // protected process, one killed by another product while it sat suspended, a disk
            // that filled — and the incident report (`incident.json`) lives in this folder.
            // Creating it first is what keeps "frozen, dump failed, error=…" from being
            // reported as nothing at all.
            let quarantine_started = Instant::now();
            match std::fs::create_dir_all(&dir) {
                Ok(()) => quarantine_dir = Some(dir.clone()),
                Err(err) => {
                    steps.push(ResponseStep::Failed {
                        stage: "quarantine_dir",
                        detail: format!("{}: {err}", dir.display()),
                    });
                    errors.push(format!("create {}: {err}", dir.display()));
                }
            }
            quarantine_ms = quarantine_started.elapsed().as_millis() as u64;
            if root_suspended {
                let dump_started = Instant::now();
                let dumped = self.control.dump_private_readwrite(root, &dir);
                dump_ms = dump_started.elapsed().as_millis() as u64;
                match dumped {
                    Ok(report) => {
                        steps.push(ResponseStep::Dump {
                            pid: alert.pid,
                            path: report.path.clone(),
                            bytes: report.bytes_written,
                        });
                        quarantine_dir = Some(dir.clone());
                        dump = Some(report);
                    }
                    Err(err) => {
                        steps.push(ResponseStep::Failed {
                            stage: "dump",
                            detail: err.to_string(),
                        });
                        errors.push(err.to_string());
                    }
                }
                // Second (and last) dump: the Attack Root, when it is a different process from
                // the primary offender. Capped at two dumps per incident so disk and latency stay
                // bounded (Task 4-1.3); written into its own sub-directory so the primary
                // `fast_rw_dump.bin` (which the key scan and the recovery wizard read) is intact.
                if attack_root != root
                    && root_suspended
                    && suspended.contains(&attack_root.as_u32())
                {
                    let attack_dir = dir.join(format!("attack_root_{}", attack_root.as_u32()));
                    let attack_started = Instant::now();
                    if let Err(err) = std::fs::create_dir_all(&attack_dir) {
                        steps.push(ResponseStep::Failed {
                            stage: "dump_attack_root",
                            detail: err.to_string(),
                        });
                        errors.push(err.to_string());
                    }
                    match self
                        .control
                        .dump_private_readwrite(attack_root, &attack_dir)
                    {
                        Ok(report) => {
                            dump_ms += attack_started.elapsed().as_millis() as u64;
                            steps.push(ResponseStep::Dump {
                                pid: attack_root.as_u32(),
                                path: report.path.clone(),
                                bytes: report.bytes_written,
                            });
                        }
                        Err(err) => {
                            dump_ms += attack_started.elapsed().as_millis() as u64;
                            steps.push(ResponseStep::Failed {
                                stage: "dump_attack_root",
                                detail: err.to_string(),
                            });
                            errors.push(err.to_string());
                        }
                    }
                }
            } else {
                steps.push(ResponseStep::DumpSkipped {
                    pid: alert.pid,
                    reason: "process still running; §Suspend failed, not dumping live RAM",
                });
            }
        } else {
            steps.push(ResponseStep::DumpSkipped {
                pid: alert.pid,
                reason: "process still running; §Suspend failed, not dumping live RAM",
            });
        }

        let _ = pass2_count;
        ResponseOutcome {
            steps,
            fully_frozen: root_suspended,
            dump,
            quarantine_dir,
            errors,
            timings: ResponseTimings {
                tree_expand_ms,
                suspend_ms,
                freeze_latency_ms,
                isolate_ms,
                quarantine_ms,
                dump_ms,
                total_ms: started.elapsed().as_millis() as u64,
            },
            frozen_lineage: lineage,
        }
    }

    /// Applies the user's "false positive: resume" decision.
    ///
    /// Resumes the process and lifts its network block. Whitelisting itself belongs to
    /// `blackwall-svc` (it owns the persistent DB), so it is not done here.
    pub fn accept_false_positive(
        &self,
        pid: ProcessId,
        image_path: &Path,
    ) -> Result<Vec<ResponseStep>, OsError> {
        let mut steps = Vec::new();
        match self.control.resume(pid) {
            Ok(()) => steps.push(ResponseStep::Suspend {
                pid: pid.as_u32(),
                ok: false,
            }),
            Err(err) => return Err(err),
        }
        self.isolator.unblock_process(pid)?;
        steps.push(ResponseStep::IsolateNetwork {
            pid: pid.as_u32(),
            ok: false,
        });
        let _ = image_path;
        Ok(steps)
    }

    /// Host-wide emergency isolation (tray one-click).
    pub fn isolate_host(&self) -> Result<(), OsError> {
        self.isolator.isolate_host()
    }

    /// Lifts host-wide isolation.
    pub fn unisolate_host(&self) -> Result<(), OsError> {
        self.isolator.unisolate_host()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::SignalHit;
    use crate::scorer::{Severity, Signal};
    use crate::traits::{
        CallLog, IsolationState, MockNetworkIsolator, MockProcessControl, PlatformCall,
    };

    fn alert(pid: u32) -> AlertEvent {
        AlertEvent {
            event_id: format!("1700000000000-{pid}"),
            pid,
            group_id: u64::from(pid),
            image_path: r"C:\BlackWallSandbox\sim.exe".to_string(),
            command_line: Some(
                r"C:\BlackWallSandbox\sim.exe --target-dir C:\BlackWallSandbox".into(),
            ),
            sha256: None,
            score: 145,
            severity: Severity::Critical,
            signals: vec![SignalHit::new(Signal::CanaryModify, 1, 1_700_000_000_000)],
            detected_at_ms: 1_700_000_001_000,
            quarantine_dir: None,
            frozen: false,
        }
    }

    fn tree(root: u32, children: &[u32]) -> Vec<ProcessInfo> {
        let mut infos = vec![ProcessInfo::root(root, r"C:\BlackWallSandbox\sim.exe", 1)];
        for (index, child) in children.iter().enumerate() {
            let mut info = ProcessInfo::root(*child, r"C:\BlackWallSandbox\sim.exe", 2);
            info.parent = Some(ProcessId(root));
            info.group = crate::traits::ProcessGroupId::for_pid(root);
            info.start_time_ms = 2 + index as u64;
            infos.push(info);
        }
        infos
    }

    #[test]
    fn the_freeze_stage_is_measured_apart_from_the_dump() {
        // Issue #17: the VM reported `freeze latency 240 ms` from a number that also wrapped the
        // WFP block and a 688 KB dump. The TDD's `< 150 ms` is about `NtSuspendProcess`
        // completing, so the responder has to say when that was. A slow suspend and an instant
        // dump are enough to prove the two are not the same number.
        use std::time::Duration;

        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.set_tree(tree(4242, &[4243]));
        control.set_suspend_delay(Duration::from_millis(40));
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let root = std::env::temp_dir().join(format!(
            "bw_pipeline_timings_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let pipeline = DefenderPipeline::new(control, isolator, root.clone());

        let outcome = pipeline.respond(&alert(4242));
        let timings = outcome.timings;

        // Two suspends at 40 ms each are inside the freeze window...
        assert!(
            timings.suspend_ms >= 40,
            "the suspends are timed: {timings:?}"
        );
        assert!(
            timings.freeze_latency_ms >= timings.suspend_ms,
            "the freeze window contains every suspend: {timings:?}"
        );
        assert!(
            timings.freeze_latency_ms >= 40,
            "the freeze window reaches the suspends: {timings:?}"
        );
        assert!(
            timings.tree_expand_ms <= timings.freeze_latency_ms,
            "the enumeration is inside the freeze window: {timings:?}"
        );
        // ...and the work that follows them is not, which is the whole point of the split.
        assert!(
            timings.dump_ms < timings.freeze_latency_ms,
            "the dump is after the freeze, not inside it: {timings:?}"
        );
        assert!(
            timings.total_ms >= timings.freeze_latency_ms + timings.isolate_ms + timings.dump_ms,
            "the total covers every stage: {timings:?}"
        );
        assert!(
            timings.summary().contains("freeze=") && timings.summary().contains("dump="),
            "the one-line summary names the stages: {}",
            timings.summary()
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_failed_dump_still_leaves_a_quarantine_folder_behind() {
        // The program is frozen, so the freeze already happened on the user's machine; the dump
        // can still fail (a protected process, one killed by another product while suspended, a
        // disk that filled). Before wave 19 that turned the *whole* evidence trail into nothing:
        // no folder, no `incident.json`, and a frozen process with no record of why.
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.fail_dump_for(4242);
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let root = std::env::temp_dir().join(format!(
            "bw_pipeline_dumpfail_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let pipeline = DefenderPipeline::new(control, isolator, root.clone());

        let outcome = pipeline.respond(&alert(4242));

        assert!(outcome.fully_frozen);
        assert!(outcome.dump.is_none(), "nothing was written");
        let directory = outcome
            .quarantine_dir
            .clone()
            .expect("the evidence folder exists even when the dump does not");
        assert!(directory.is_dir(), "{}", directory.display());
        assert!(
            outcome
                .steps
                .iter()
                .any(|step| matches!(step, ResponseStep::Failed { stage: "dump", .. })),
            "the failure is a step: {:?}",
            outcome.steps
        );
        assert_eq!(outcome.errors.len(), 1, "{:?}", outcome.errors);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn response_order_is_suspend_then_isolate_then_dump() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.set_tree(tree(4242, &[4243]));
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let pipeline = DefenderPipeline::new(control, isolator, PathBuf::from("C:\\Quarantine"));

        let outcome = pipeline.respond(&alert(4242));

        assert!(outcome.fully_frozen);
        assert_eq!(outcome.suspended_pids(), vec![4242, 4243]);
        assert!(outcome.errors.is_empty());

        assert_eq!(
            log.calls(),
            vec![
                PlatformCall::Suspend(ProcessId(4242)),
                PlatformCall::Suspend(ProcessId(4243)),
                PlatformCall::BlockProcess(ProcessId(4242)),
                PlatformCall::Dump(ProcessId(4242)),
            ]
        );

        // No termination is ever issued by the responder.
        assert!(!log
            .calls()
            .iter()
            .any(|call| matches!(call, PlatformCall::Terminate(_))));

        let dump = outcome.dump.as_ref().expect("dump");
        assert_eq!(
            dump.path,
            PathBuf::from("C:\\Quarantine")
                .join("1700000001000_4242")
                .join("fast_rw_dump.bin")
        );
        assert_eq!(
            outcome.quarantine_dir,
            Some(PathBuf::from("C:\\Quarantine").join("1700000001000_4242"))
        );
    }

    #[test]
    fn children_are_left_running_when_the_root_cannot_be_suspended() {
        let control = MockProcessControl::default();
        control.set_tree(tree(4242, &[4243, 4244]));
        control.fail_suspend_for(4242);
        let pipeline =
            DefenderPipeline::new(control, MockNetworkIsolator::default(), PathBuf::from("q"));

        let outcome = pipeline.respond(&alert(4242));

        assert!(!outcome.fully_frozen);
        assert!(outcome.suspended_pids().is_empty());
        assert!(pipeline.control().suspended_pids().is_empty());
    }

    #[test]
    fn dump_is_skipped_when_suspend_fails_but_network_is_still_isolated() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.fail_suspend_for(4242);
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let pipeline = DefenderPipeline::new(control, isolator, PathBuf::from("q"));

        let outcome = pipeline.respond(&alert(4242));

        assert!(!outcome.fully_frozen);
        assert!(outcome.dump.is_none());
        assert_eq!(outcome.errors.len(), 1);
        assert_eq!(
            log.calls(),
            vec![
                PlatformCall::Suspend(ProcessId(4242)),
                PlatformCall::BlockProcess(ProcessId(4242)),
            ]
        );
        assert!(matches!(
            outcome.steps.last(),
            Some(ResponseStep::DumpSkipped { .. })
        ));
    }

    #[test]
    fn false_positive_resume_undoes_suspend_and_block() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let pipeline = DefenderPipeline::new(control, isolator, PathBuf::from("q"));

        pipeline.respond(&alert(77));
        pipeline
            .accept_false_positive(ProcessId(77), Path::new(r"C:\BlackWallSandbox\sim.exe"))
            .expect("resume");

        let calls = log.calls();
        assert_eq!(
            &calls[calls.len() - 2..],
            &[
                PlatformCall::Resume(ProcessId(77)),
                PlatformCall::UnblockProcess(ProcessId(77)),
            ]
        );
        assert_eq!(
            pipeline.isolator().isolation_state(),
            IsolationState::Normal
        );
    }

    #[test]
    fn host_isolation_is_delegated() {
        let control = MockProcessControl::default();
        let isolator = MockNetworkIsolator::default();
        let pipeline = DefenderPipeline::new(control, isolator, PathBuf::from("q"));

        pipeline.isolate_host().expect("isolate");
        assert_eq!(
            pipeline.isolator().isolation_state(),
            IsolationState::HostIsolated
        );
        pipeline.unisolate_host().expect("unisolate");
        assert_eq!(
            pipeline.isolator().isolation_state(),
            IsolationState::Normal
        );
    }

    #[test]
    fn empty_tree_falls_back_to_the_alert_pid() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let pipeline = DefenderPipeline::new(control, isolator, PathBuf::from("q"));

        let outcome = pipeline.respond(&alert(9));
        assert!(outcome.fully_frozen);
        assert_eq!(outcome.suspended_pids(), vec![9]);
        assert_eq!(
            outcome.steps[0],
            ResponseStep::TreeDiscovered { pids: vec![9] }
        );
    }

    fn worker_tree(attack_root: u32, worker: u32) -> Vec<ProcessInfo> {
        let mut root = ProcessInfo::root(attack_root, r"C:\BlackWallSandbox\agent.exe", 1);
        root.parent = Some(ProcessId(400));
        let mut child = ProcessInfo::root(worker, r"C:\Windows\System32\cmd.exe", 2);
        child.parent = Some(ProcessId(attack_root));
        child.group = crate::traits::ProcessGroupId::for_pid(attack_root);
        vec![root, child]
    }

    #[test]
    fn the_attack_root_is_suspended_before_the_detected_worker() {
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        control.set_tree(worker_tree(4242, 4243));
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let root_dir = std::env::temp_dir().join(format!(
            "bw_pipeline_lineage_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pipeline = DefenderPipeline::new(control, isolator, root_dir.clone());

        // The detected process is the worker 4243; the tree root 4242 is the Attack Root.
        let outcome = pipeline.respond(&alert(4243));
        assert!(outcome.fully_frozen);
        let suspends: Vec<u32> = log
            .calls()
            .into_iter()
            .filter_map(|call| match call {
                PlatformCall::Suspend(pid) => Some(pid.0),
                _ => None,
            })
            .collect();
        assert_eq!(
            suspends,
            vec![4242, 4243],
            "the parent stops spawning first"
        );
        let roles: Vec<(u32, &str)> = outcome
            .frozen_lineage
            .iter()
            .map(|member| (member.pid, member.role.as_str()))
            .collect();
        assert_eq!(
            roles,
            vec![(4242, "attack_root"), (4243, "primary_offender")]
        );
        // Two dumps at most: the primary offender and the Attack Root in its own folder.
        let dumps: Vec<u32> = log
            .calls()
            .into_iter()
            .filter_map(|call| match call {
                PlatformCall::Dump(pid) => Some(pid.0),
                _ => None,
            })
            .collect();
        assert_eq!(dumps, vec![4243, 4242]);
        let dir = outcome.quarantine_dir.clone().expect("quarantine dir");
        assert!(dir.join("attack_root_4242").is_dir());
        std::fs::remove_dir_all(&root_dir).ok();
    }

    /// A controller whose snapshot grows between Pass 1 and Pass 2.
    struct GrowingControl {
        calls: std::cell::Cell<usize>,
        log: CallLog,
    }

    impl ProcessControl for GrowingControl {
        fn process_tree(
            &self,
            root: ProcessId,
            _max_depth: u8,
        ) -> Result<Vec<ProcessInfo>, OsError> {
            let call = self.calls.get();
            self.calls.set(call + 1);
            let mut tree = vec![ProcessInfo::root(root.0, r"C:\BlackWallSandbox\sim.exe", 1)];
            let mut first = ProcessInfo::root(11, r"C:\BlackWallSandbox\a.exe", 2);
            first.parent = Some(root);
            tree.push(first);
            if call >= 1 {
                let mut late = ProcessInfo::root(12, r"C:\BlackWallSandbox\late.exe", 3);
                late.parent = Some(root);
                tree.push(late);
            }
            Ok(tree)
        }

        fn suspend(&self, pid: ProcessId) -> Result<(), OsError> {
            self.log.record(PlatformCall::Suspend(pid));
            Ok(())
        }

        fn resume(&self, _pid: ProcessId) -> Result<(), OsError> {
            Ok(())
        }

        fn terminate(&self, _pid: ProcessId) -> Result<(), OsError> {
            Ok(())
        }

        fn dump_private_readwrite(
            &self,
            pid: ProcessId,
            out_dir: &Path,
        ) -> Result<DumpReport, OsError> {
            Ok(DumpReport {
                pid,
                path: out_dir.join(FAST_DUMP_FILE),
                bytes_written: 1,
                regions: 1,
                elapsed_ms: 0,
                full_dump: false,
            })
        }
    }

    #[test]
    fn a_two_pass_sweep_suspends_a_child_spawned_during_pass_one() {
        let log = CallLog::new();
        let control = GrowingControl {
            calls: std::cell::Cell::new(0),
            log: log.clone(),
        };
        let root_dir = std::env::temp_dir().join(format!(
            "bw_pipeline_pass2_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pipeline =
            DefenderPipeline::new(control, MockNetworkIsolator::default(), root_dir.clone());

        let outcome = pipeline.respond(&alert(10));
        assert!(outcome.fully_frozen);
        assert_eq!(outcome.suspended_pids(), vec![10, 11, 12]);
        let suspends: Vec<u32> = log
            .calls()
            .into_iter()
            .filter_map(|call| match call {
                PlatformCall::Suspend(pid) => Some(pid.0),
                _ => None,
            })
            .collect();
        assert_eq!(suspends, vec![10, 11, 12], "pass 2 closes the spawn race");
        assert!(outcome.frozen_lineage.iter().any(|member| member.pid == 12));
        std::fs::remove_dir_all(&root_dir).ok();
    }

    #[test]
    fn a_failed_suspend_with_a_successful_network_block_still_keeps_an_incident_folder() {
        // Issue #35: `attack_root` (MapleStory.exe) refused `NtSuspendProcess` with
        // 0xc0000022 while `block_process` blocked DwarfAxe.exe. The response used to skip the
        // quarantine folder (and with it `incident.json`) because only `root_suspended` opened
        // it, so the user could neither see nor lift the WFP block without a restart.
        let log = CallLog::new();
        let control = MockProcessControl::with_log(log.clone());
        let mut child = ProcessInfo::root(22412, r"D:\Maple\NxOverlay\DwarfAxe.exe", 2);
        child.parent = Some(ProcessId(18196));
        child.group = crate::traits::ProcessGroupId::for_pid(18196);
        let mut root = ProcessInfo::root(18196, r"D:\Maple\MapleStory.exe", 1);
        root.parent = Some(ProcessId(400));
        control.set_tree(vec![root, child]);
        control.fail_suspend_for(18196);
        let isolator = MockNetworkIsolator::with_log(log.clone());
        let root_dir = std::env::temp_dir().join(format!(
            "bw_pipeline_isolate_only_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pipeline = DefenderPipeline::new(control, isolator, root_dir.clone());

        // The detected process (22412) is blocked; its Attack Root (18196) could not be frozen.
        let outcome = pipeline.respond(&alert(22412));

        assert!(!outcome.fully_frozen);
        assert!(outcome.network_isolated(), "isolate=ok is in the steps");
        assert!(outcome.isolated_without_freeze());
        assert!(
            outcome.dump.is_none(),
            "nothing is dumped from a live process"
        );
        let directory = outcome
            .quarantine_dir
            .clone()
            .expect("an isolated process gets an incident folder too");
        assert!(directory.is_dir(), "{}", directory.display());
        assert!(!directory.join(FAST_DUMP_FILE).exists());
        assert!(outcome.steps.iter().any(|step| matches!(
            step,
            ResponseStep::IsolateNetwork {
                pid: 22412,
                ok: true
            }
        )));
        assert!(outcome
            .steps
            .iter()
            .any(|step| matches!(step, ResponseStep::DumpSkipped { pid: 22412, .. })));
        assert_eq!(outcome.errors.len(), 1, "only the suspend failed");
        assert_eq!(
            log.calls(),
            vec![
                PlatformCall::Suspend(ProcessId(18196)),
                PlatformCall::BlockProcess(ProcessId(22412)),
            ]
        );
        std::fs::remove_dir_all(&root_dir).ok();
    }

    #[test]
    fn a_failed_suspend_and_a_failed_block_leaves_no_incident_folder() {
        // Nothing contained the process: a folder would claim a response that did not happen.
        let control = MockProcessControl::default();
        control.fail_suspend_for(4242);
        struct FailingIsolator;
        impl NetworkIsolator for FailingIsolator {
            fn block_process(&self, _pid: ProcessId, _image: &Path) -> Result<(), OsError> {
                Err(OsError::new("WFP", "block failed"))
            }
            fn unblock_process(&self, _pid: ProcessId) -> Result<(), OsError> {
                Ok(())
            }
            fn isolate_host(&self) -> Result<(), OsError> {
                Ok(())
            }
            fn unisolate_host(&self) -> Result<(), OsError> {
                Ok(())
            }
            fn isolation_state(&self) -> IsolationState {
                IsolationState::Normal
            }
        }
        let root_dir = std::env::temp_dir().join(format!(
            "bw_pipeline_no_containment_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let pipeline = DefenderPipeline::new(control, FailingIsolator, root_dir.clone());
        let outcome = pipeline.respond(&alert(4242));
        assert!(!outcome.fully_frozen);
        assert!(!outcome.network_isolated());
        assert!(outcome.quarantine_dir.is_none());
        assert!(!root_dir.exists(), "nothing was written");
    }
}
