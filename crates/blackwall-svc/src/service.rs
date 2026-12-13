//! Windows Service Control Manager integration.
//!
//! `blackwall-svc` is a normal Windows service (`SERVICE_AUTO_START`, LocalSystem) that
//! runs the detection loop in Session 0. `--console` bypasses the SCM so the same binary
//! can be driven by the E2E harness and by CI:
//!
//! ```text
//! sc.exe create BlackWall binPath= "C:\Program Files\BlackWall\blackwall-svc.exe"
//! sc.exe failure BlackWall reset= 86400 actions= restart/5000/restart/5000/restart/5000
//! ```
//!
//! ## What the SCM is told, and why it matters
//!
//! The SCM has one lever and no patience: it asks for a stop and, if `SERVICE_STOP_PENDING`
//! does not keep advancing, it kills the process. Three things were wrong before wave 5, and
//! every one of them lands on the user:
//!
//! 1. **The service never learned that the worker stopped.** `stop_rx.recv()` blocked for
//!    ever when the detection loop ended on its own (`--max-seconds`, a fatal configuration
//!    error). The process stayed alive, the SCM kept waiting, and the machine had a
//!    "protecting" service that had already given up. The wait now races the worker's exit.
//! 2. **`PRESHUTDOWN` was not accepted**, so the machine's shutdown asked for the shorter
//!    `STOP` window and the flush could be cut in half. The service now accepts it and gets
//!    the 180-second window the control exists for ([`crate::shutdown`]).
//! 3. **No checkpoints were reported while flushing.** A single `STOP_PENDING` with a fixed
//!    checkpoint reads, to the SCM, as "no progress"; after `wait_hint` it is killed the same
//!    way an unresponsive service is. The monitor reports an advancing checkpoint every two
//!    seconds until the flush is done or its budget runs out.
//!
//! Stop requests set the shared stop flag; the loop then lifts isolation, resumes every
//! process it froze and releases the instance lock before reporting `SERVICE_STOPPED`, so a
//! restart never leaves a program suspended or a folder locked.

#![cfg(windows)]

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::cli::CliOptions;
use crate::config;
use crate::shutdown::{ShutdownMonitor, StatusTick, StopReason};

/// Service name registered with the SCM.
pub const SERVICE_NAME: &str = "BlackWall";
/// Human-readable display name.
pub const SERVICE_DISPLAY_NAME: &str = "BlackWall Ransomware Defence";
/// How often the SCM wait re-checks whether the worker ended on its own.
const WORKER_POLL: Duration = Duration::from_millis(500);

define_windows_service!(ffi_service_main, service_main);

/// Dispatches to the SCM. Blocks until the service stops.
pub fn run() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(err) = run_service() {
        eprintln!("[svc] service failed: {err}");
    }
}

fn run_service() -> windows_service::Result<()> {
    let (event_tx, event_rx) = mpsc::channel::<StopReason>();

    let handler = move |control_event| -> ServiceControlHandlerResult {
        let reason = match control_event {
            ServiceControl::Stop => StopReason::Stop,
            ServiceControl::Shutdown => StopReason::Shutdown,
            ServiceControl::Preshutdown => StopReason::Preshutdown,
            ServiceControl::Interrogate => return ServiceControlHandlerResult::NoError,
            _ => return ServiceControlHandlerResult::NotImplemented,
        };
        // A channel send cannot fail here unless the receiver is gone, which only happens
        // when the process is already past the wait — the SCM is still owed an answer.
        let _ = event_tx.send(reason);
        ServiceControlHandlerResult::NoError
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, handler)?;
    status_handle.set_service_status(service_status(ServiceState::Running, 0, 0))?;

    // The loop and the SCM thread share one monitor: the loop records the flush steps it
    // performs, this thread turns them into `STOP_PENDING`/`STOPPED` reports.
    let monitor = Arc::new(Mutex::new(ShutdownMonitor::begin(StopReason::Stop, 0)));
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = stop.clone();
    let worker_monitor = monitor.clone();

    let worker = std::thread::Builder::new()
        .name("bw-service-loop".to_string())
        .spawn(move || {
            let options = service_options();
            crate::run_service_loop(&options, worker_stop, worker_monitor)
        })
        .map_err(|err| windows_service::Error::Winapi(std::io::Error::other(err)))?;

    // Wait for the first of: a control request, or the worker ending on its own. The second
    // case used to leave the service hanging with no protection and no answer to the SCM.
    let started = Instant::now();
    let mut reason: Option<StopReason> = None;
    while reason.is_none() {
        match event_rx.recv_timeout(WORKER_POLL) {
            Ok(requested) => reason = Some(requested),
            Err(RecvTimeoutError::Timeout) => {
                if worker.is_finished() {
                    reason = Some(StopReason::WorkerFinished);
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                // The handler was released without a stop request; the only thing left to
                // watch is the worker.
                if worker.is_finished() {
                    reason = Some(StopReason::WorkerFinished);
                } else {
                    std::thread::sleep(WORKER_POLL);
                }
            }
        }
    }
    let reason = reason.unwrap_or(StopReason::WorkerFinished);

    if let Ok(mut guard) = monitor.lock() {
        guard.rebase(reason, elapsed_ms(started));
    }

    if reason.needs_flush() {
        stop.store(true, Ordering::SeqCst);
        report_pending(&status_handle, &monitor, elapsed_ms(started));
        // Report progress until the worker is done or the budget is spent. Killing it early
        // would lose the resume of frozen processes, which is the one thing this flush exists
        // to do.
        while !worker.is_finished() {
            if monitor
                .lock()
                .map(|guard| guard.over_budget(elapsed_ms(started)))
                .unwrap_or(false)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
            report_pending(&status_handle, &monitor, elapsed_ms(started));
        }
    }

    // A budget that ran out must end the wait, not be followed by an unbounded `join`
    // (hardening wave 15). The worker gets one short grace, then the SCM is told the truth: a
    // `SERVICE_STOPPED` with a distinct exit code, and the process exits so the remaining thread
    // cannot hold a stopping service in `STOP_PENDING` for ever — which is the picture the SCM
    // resolves by killing the process anyway, only without the log line that explains it.
    let joined = crate::shutdown::wait_for_finish(
        || worker.is_finished(),
        crate::shutdown::WORKER_JOIN_GRACE,
        crate::shutdown::WORKER_JOIN_POLL,
    );
    if !joined {
        let summary = monitor
            .lock()
            .map(|guard| guard.report())
            .unwrap_or_else(|_| "reason=- steps=0/7 complete=false".to_string());
        // This thread has no logger, and its stderr goes nowhere under the SCM — so the one
        // line that explains a force-finished flush used to exist only in a console nobody
        // reads. Write it into the service log the support bundle collects (hardening wave
        // 16); a failure to write it cannot change what happens next.
        let options = service_options();
        if let Some(path) = crate::config::effective_log_file(&options) {
            let _ = crate::logging::append_event(
                &path,
                "error",
                "shutdown_join_timeout",
                &[
                    ("reason", reason.to_string()),
                    ("flush", summary.clone()),
                    (
                        "exit_code",
                        crate::shutdown::EXIT_FLUSH_OVER_BUDGET.to_string(),
                    ),
                ],
            );
        }
        eprintln!(
            "[svc] shutdown_join_timeout reason={} flush={}",
            reason, summary
        );
        let _ = status_handle.set_service_status(service_status(
            ServiceState::Stopped,
            crate::shutdown::EXIT_FLUSH_OVER_BUDGET,
            0,
        ));
        std::process::exit(crate::shutdown::EXIT_FLUSH_OVER_BUDGET as i32);
    }

    let exit_code = worker.join().unwrap_or(1) as u32;
    let _ = status_handle.set_service_status(service_status(ServiceState::Stopped, exit_code, 0));
    Ok(())
}

/// Sends one `STOP_PENDING` when the monitor says a checkpoint is due.
///
/// `now_ms` is milliseconds since the service loop started, the same clock the monitor was
/// rebased with; the checkpoint is what tells the SCM the flush is still making progress.
fn report_pending(
    status_handle: &service_control_handler::ServiceStatusHandle,
    monitor: &Arc<Mutex<ShutdownMonitor>>,
    now_ms: u64,
) {
    let tick = monitor.lock().ok().and_then(|mut guard| guard.tick(now_ms));
    if let Some(tick) = tick {
        let _ = status_handle.set_service_status(status_from_tick(tick));
    }
}

/// Milliseconds since `started` (the monitor's clock).
fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

fn status_from_tick(tick: StatusTick) -> ServiceStatus {
    let state = if tick.pending {
        ServiceState::StopPending
    } else {
        ServiceState::Stopped
    };
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accepted_controls(),
        exit_code: ServiceExitCode::Win32(tick.exit_code),
        checkpoint: tick.checkpoint,
        wait_hint: if tick.wait_hint.is_zero() {
            Duration::from_secs(5)
        } else {
            tick.wait_hint
        },
        process_id: None,
    }
}

/// The controls this build answers.
///
/// `PRESHUTDOWN` is the difference between a flush that finishes and one that is cut in half
/// when the machine goes down; `SHUTDOWN` is the older, shorter version of the same request.
const fn accepted_controls() -> ServiceControlAccept {
    ServiceControlAccept::STOP
        .union(ServiceControlAccept::SHUTDOWN)
        .union(ServiceControlAccept::PRESHUTDOWN)
}

fn service_status(state: ServiceState, exit_code: u32, checkpoint: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accepted_controls(),
        exit_code: ServiceExitCode::Win32(exit_code),
        checkpoint,
        wait_hint: Duration::from_secs(5),
        process_id: None,
    }
}

/// Options used when the SCM starts the service without arguments.
fn service_options() -> CliOptions {
    // Session 0 has no user profile; protect BlackWall's own ProgramData folder until the
    // installer hands over the real per-user folders in Phase 2.
    let protected = config::default_protected_root();
    let _ = std::fs::create_dir_all(&protected);

    CliOptions {
        service: true,
        watch_dirs: vec![protected],
        quarantine_dir: Some(config::default_quarantine_root()),
        ..CliOptions::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_status_accepts_stop_shutdown_and_preshutdown() {
        let status = service_status(ServiceState::Running, 0, 0);
        assert!(status
            .controls_accepted
            .contains(ServiceControlAccept::STOP));
        assert!(status
            .controls_accepted
            .contains(ServiceControlAccept::SHUTDOWN));
        assert!(
            status
                .controls_accepted
                .contains(ServiceControlAccept::PRESHUTDOWN),
            "the machine's shutdown must be able to ask for the long window"
        );
        assert_eq!(status.current_state, ServiceState::Running);
    }

    #[test]
    fn a_pending_tick_is_reported_as_stop_pending_with_its_checkpoint() {
        let status = status_from_tick(StatusTick {
            pending: true,
            checkpoint: 3,
            wait_hint: Duration::from_secs(5),
            exit_code: 0,
        });
        assert_eq!(status.current_state, ServiceState::StopPending);
        assert_eq!(status.checkpoint, 3);
        assert_eq!(status.wait_hint, Duration::from_secs(5));
    }

    #[test]
    fn a_finished_tick_is_reported_as_stopped_with_the_exit_code() {
        let status = status_from_tick(StatusTick {
            pending: false,
            checkpoint: 4,
            wait_hint: Duration::ZERO,
            exit_code: 7,
        });
        assert_eq!(status.current_state, ServiceState::Stopped);
        assert_eq!(status.exit_code, ServiceExitCode::Win32(7));
    }

    #[test]
    fn service_options_watch_the_programdata_folder() {
        let options = service_options();
        assert!(options.service);
        assert_eq!(options.watch_dirs.len(), 1);
        assert!(options.watch_dirs[0]
            .to_string_lossy()
            .contains("BlackWall"));
        assert!(options.quarantine_dir.is_some());
    }
}
