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
//! Stop requests set the shared stop flag; the loop then resumes every process it froze
//! before reporting `SERVICE_STOPPED`, so a service restart never leaves a program
//! suspended.

#![cfg(windows)]

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::cli::CliOptions;
use crate::config;

/// Service name registered with the SCM.
pub const SERVICE_NAME: &str = "BlackWall";
/// Human-readable display name.
pub const SERVICE_DISPLAY_NAME: &str = "BlackWall Ransomware Defence";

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
    let (stop_tx, stop_rx) = mpsc::channel();

    let handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, handler)?;
    status_handle.set_service_status(service_status(ServiceState::Running))?;

    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = stop.clone();

    let worker = std::thread::Builder::new()
        .name("bw-service-loop".to_string())
        .spawn(move || {
            let options = service_options();
            crate::run_service_loop(&options, worker_stop)
        })
        .map_err(|err| windows_service::Error::Winapi(std::io::Error::other(err)))?;

    // Wait for the SCM stop request, then let the loop finish its clean shutdown.
    let _ = stop_rx.recv();
    stop.store(true, Ordering::SeqCst);
    let _ = status_handle.set_service_status(service_status(ServiceState::StopPending));
    let _ = worker.join();
    let _ = status_handle.set_service_status(service_status(ServiceState::Stopped));

    Ok(())
}

fn service_status(state: ServiceState) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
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
    fn service_status_accepts_stop() {
        let status = service_status(ServiceState::Running);
        assert!(status
            .controls_accepted
            .contains(ServiceControlAccept::STOP));
        assert_eq!(status.current_state, ServiceState::Running);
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
