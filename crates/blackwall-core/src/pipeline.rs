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

use std::path::{Path, PathBuf};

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

        let mut root_suspended = false;
        for info in &tree {
            match self.control.suspend(info.pid) {
                Ok(()) => {
                    steps.push(ResponseStep::Suspend {
                        pid: info.pid.as_u32(),
                        ok: true,
                    });
                    if info.pid == root {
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

        let image_path = tree
            .iter()
            .find(|info| info.pid == root)
            .map(|info| info.image_path.clone())
            .unwrap_or_else(|| PathBuf::from(&alert.image_path));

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

        let mut dump = None;
        let mut quarantine_dir = None;
        if root_suspended {
            let dir = self
                .quarantine_root
                .join(format!("{}_{}", alert.detected_at_ms, alert.pid));
            // The folder comes before the dump (hardening wave 19). A program that was frozen is a
            // fact about the user's machine whether or not its memory could still be read — a
            // protected process, one killed by another product while it sat suspended, a disk
            // that filled — and the incident report (`incident.json`) lives in this folder.
            // Creating it first is what keeps "frozen, dump failed, error=…" from being
            // reported as nothing at all.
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
            match self.control.dump_private_readwrite(root, &dir) {
                Ok(report) => {
                    steps.push(ResponseStep::Dump {
                        pid: alert.pid,
                        path: report.path.clone(),
                        bytes: report.bytes_written,
                    });
                    quarantine_dir = Some(dir);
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
        } else {
            steps.push(ResponseStep::DumpSkipped {
                pid: alert.pid,
                reason: "process still running; §Suspend failed, not dumping live RAM",
            });
        }

        ResponseOutcome {
            steps,
            fully_frozen: root_suspended,
            dump,
            quarantine_dir,
            errors,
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
}
