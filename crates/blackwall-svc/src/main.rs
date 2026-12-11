//! `blackwall-svc` — the BlackWall defence service.
//!
//! Two entry points share one loop:
//!
//! * `blackwall-svc --service` (default on Windows) — started by the Service Control
//!   Manager in Session 0,
//! * `blackwall-svc --console --watch-dir … --quarantine-dir …` — foreground mode used by
//!   the E2E harness, `scripts/ci-smoke-windows.ps1` and local debugging.
//!
//! Flow of one detection, in order and always without terminating anything:
//!
//! ```text
//! ReadDirectoryChangesW → PID correlation → +100 CanaryModify → score ≥ 100
//!   → NtSuspendProcess (tree) → WFP block → fast_rw_dump.bin
//!   → key_candidates.json + incident.json → status visible to the tray (named pipe)
//! ```
//!
//! Flow of a user decision from the tray, once the client's token is elevated:
//!
//! ```text
//! pipe → authz → FalsePositiveResume: NtResumeProcess → WFP unblock → allowlist
//!              → Terminate: TerminateProcess (explicit decision only) → WFP unblock
//!              → HostIsolate / HostUnisolate: WFP host filters
//! ```

#![allow(dead_code)]

mod action_service;
mod allowlist;
mod artifacts;
mod authz;
mod canary_deploy;
mod cli;
mod config;
mod dumper;
mod freezer;
mod intel;
mod logging;
mod pipe_server;
mod runtime;
mod watcher;
mod wfp;
mod whitelist;

#[cfg(windows)]
mod service;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use blackwall_core::traits::FsWatcher;

use action_service::{ActionDispatcher, ServiceState};
use allowlist::AllowlistStore;
use cli::CliOptions;
use config::ServiceConfig;
use intel::IntelService;
use logging::Logger;
use runtime::{DetectionOutcome, EventVerdict, Runtime, RuntimeConfig};

/// Exit code for a configuration error.
const EXIT_CONFIG: u8 = 2;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    let options = match cli::parse(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("[svc] {message}");
            eprint!("{}", cli::USAGE);
            return ExitCode::from(EXIT_CONFIG);
        }
    };

    if options.help {
        print!("{}", cli::USAGE);
        return ExitCode::SUCCESS;
    }

    #[cfg(windows)]
    if !options.console {
        return match service::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("[svc] service dispatch failed: {err}");
                ExitCode::from(EXIT_CONFIG)
            }
        };
    }

    #[cfg(not(windows))]
    if !options.console {
        eprintln!(
            "[svc] service mode requires Windows; re-run with --console and an explicit --watch-dir"
        );
        eprint!("{}", cli::USAGE);
        return ExitCode::from(EXIT_CONFIG);
    }

    let stop = Arc::new(AtomicBool::new(false));
    ExitCode::from(run_service_loop(&options, stop))
}

/// Runs the detection loop until `stop` is set (or `--max-seconds` elapses).
///
/// Shared by `--console` and the SCM entry point. Returns the process exit code.
pub(crate) fn run_service_loop(options: &CliOptions, stop: Arc<AtomicBool>) -> u8 {
    let logger = match Logger::new(options.log_file.clone(), options.verbose) {
        Ok(logger) => Arc::new(logger),
        Err(err) => {
            eprintln!("[svc] cannot open log file: {err}");
            return EXIT_CONFIG;
        }
    };

    let config = match ServiceConfig::from_cli(options) {
        Ok(config) => config,
        Err(message) => {
            logger.error("config_invalid", &[("detail", message)]);
            return EXIT_CONFIG;
        }
    };

    if let Err(err) = canary_deploy::ensure_directory(&config.quarantine_root) {
        logger.warn("quarantine_create_failed", &[("detail", err.to_string())]);
    }

    // 1. Decoys first, so the watcher never sees a folder without canaries.
    if config.deploy_canaries {
        for report in canary_deploy::deploy_canaries_into(&config.watch_dirs) {
            logger.info(
                "canaries_deployed",
                &[
                    ("directory", report.directory.display().to_string()),
                    ("created", report.created.len().to_string()),
                    ("existing", report.existing.len().to_string()),
                    ("errors", report.errors.len().to_string()),
                ],
            );
            for error in &report.errors {
                logger.warn("canary_deploy_error", &[("detail", error.clone())]);
            }
        }
    }

    // 2. Persistent allowlist ("false positive" decisions survive a restart).
    let allowlist = Arc::new(AllowlistStore::load(Some(config.allowlist_path.clone())));
    if let Some(error) = allowlist.load_error() {
        logger.warn("allowlist_unreadable", &[("detail", error.to_string())]);
    }

    // 3. OS layers + runtime.
    let mut control = freezer::PlatformProcessControl::new(config.max_dump_bytes);
    control.protect(std::process::id());

    #[cfg(windows)]
    let filter: Box<dyn runtime::FastPathFilter> =
        Box::new(whitelist::ServiceFastPathFilter::new(allowlist.clone()));
    #[cfg(not(windows))]
    let filter: Box<dyn runtime::FastPathFilter> = Box::new(runtime::NoFastPathFilter);

    let mut runtime = Runtime::new(
        RuntimeConfig {
            quarantine_root: config.quarantine_root.clone(),
            max_dump_bytes: config.max_dump_bytes,
            protected_pids: vec![std::process::id()],
        },
        control,
        wfp::PlatformNetworkIsolator::new(),
        filter,
    );
    runtime.set_allowlist(allowlist.clone());

    // 3b. Threat intelligence: Bloom filter in front of the SQLite IOC store, plus the
    //     compiled `yara-x` rule bundle. A database that cannot be opened degrades to an
    //     in-memory store instead of losing the detection path (KH-024).
    let intel = Arc::new(IntelService::open(
        config.intel_dir.clone(),
        (now_ms() / 1_000) as i64,
    ));
    if let Some(detail) = intel.open_error() {
        logger.warn("intel_db_fallback", &[("detail", detail.to_string())]);
    }
    runtime.set_intel(intel.clone());

    let started = Instant::now();
    let state = Arc::new(ServiceState::new(
        runtime,
        logger.clone(),
        config.watch_dirs.clone(),
        started,
    ));

    // 4. Watcher.
    #[cfg(windows)]
    let mut watcher = watcher::PlatformFsWatcher::new().with_logger(logger.clone());
    #[cfg(not(windows))]
    let mut watcher = watcher::PlatformFsWatcher::new();
    for directory in &config.watch_dirs {
        match watcher.watch(directory) {
            Ok(()) => logger.info(
                "watching",
                &[("directory", directory.display().to_string())],
            ),
            Err(err) => logger.error(
                "watch_failed",
                &[
                    ("directory", directory.display().to_string()),
                    ("detail", err.to_string()),
                ],
            ),
        }
    }

    // 5. IPC pipe server. Status queries are read-only; every user action is authorized
    //    against the calling process's token inside `ServiceState::dispatch`.
    let dispatcher: Arc<dyn ActionDispatcher> = state.clone();
    let pipe = match pipe_server::start(dispatcher, logger.clone()) {
        Ok(server) => Some(server),
        Err(err) => {
            logger.warn("pipe_start_failed", &[("detail", err.to_string())]);
            None
        }
    };

    logger.info(
        "ready",
        &[
            ("watch_dirs", config.watch_dirs.len().to_string()),
            ("quarantine", config.quarantine_root.display().to_string()),
            ("allowlist", config.allowlist_path.display().to_string()),
            ("allowlist_entries", allowlist.len().to_string()),
            ("intel_db", config.intel_dir.display().to_string()),
            ("intel_iocs", intel.ioc_count().to_string()),
            ("intel_rules", intel.rule_count().to_string()),
            ("intel_memory_only", intel.is_memory_only().to_string()),
            ("version", env!("CARGO_PKG_VERSION").to_string()),
            (
                "platform_layers",
                format!(
                    "watch={} suspend={} wfp={} dump={} signature={} ipc={}",
                    watcher::PlatformFsWatcher::available(),
                    freezer::available(),
                    wfp::available(),
                    dumper::available(),
                    whitelist::available(),
                    pipe_server::available(),
                ),
            ),
        ],
    );

    // 6. Detection loop. The pipe thread shares the runtime through `ServiceState`.
    let mut events = Vec::new();
    let mut stop_reason = "stop_requested";

    while !stop.load(Ordering::SeqCst) {
        if let Some(max_seconds) = config.max_seconds {
            if started.elapsed().as_secs() >= max_seconds {
                stop_reason = "max_seconds_reached";
                break;
            }
        }

        match watcher.poll_events(&mut events) {
            Ok(_) => {}
            Err(err) => logger.warn("poll_failed", &[("detail", err.to_string())]),
        }

        for event in events.drain(..) {
            let verdict = state.on_file_event(&event, now_ms());
            log_verdict(&logger, &verdict);
        }

        std::thread::sleep(Duration::from_millis(config.tick_ms));
    }

    // 7. Clean shutdown: resume everything we froze, release the pipe.
    let resumed = state.shutdown();
    if let Some(pipe) = pipe {
        pipe.stop();
    }
    watcher.stop();
    logger.info(
        "shutdown",
        &[
            ("reason", stop_reason.to_string()),
            ("resumed_pids", format!("{resumed:?}")),
            ("uptime_s", started.elapsed().as_secs().to_string()),
            ("ignored_events", state.ignored_events().to_string()),
        ],
    );

    0
}

fn log_verdict(logger: &Arc<Logger>, verdict: &EventVerdict) {
    match verdict {
        EventVerdict::Ignored("unattributed") => {
            logger.warn(
                "unattributed_canary_event",
                &[(
                    "detail",
                    "no PID could be correlated; not freezing".to_string(),
                )],
            );
        }
        EventVerdict::Ignored(reason) => {
            if logger.is_verbose() {
                logger.info("event_ignored", &[("reason", (*reason).to_string())]);
            }
        }
        EventVerdict::Watched { pid, score } => {
            if logger.is_verbose() {
                logger.info(
                    "signal_recorded",
                    &[("pid", pid.to_string()), ("score", score.to_string())],
                );
            }
        }
        EventVerdict::Suspicious { pid, score } => {
            logger.info(
                "suspicious",
                &[("pid", pid.to_string()), ("score", score.to_string())],
            );
        }
        EventVerdict::AlreadyFrozen { pid } => {
            logger.info("already_frozen", &[("pid", pid.to_string())]);
        }
        EventVerdict::Frozen(outcome) => log_detection(logger, outcome),
    }
}

fn log_detection(logger: &Arc<Logger>, outcome: &DetectionOutcome) {
    let response = &outcome.response;
    logger.warn(
        "detection",
        &[
            ("pid", outcome.alert.pid.to_string()),
            ("score", outcome.alert.score.to_string()),
            ("severity", outcome.alert.severity.to_string()),
            ("image_path", outcome.alert.image_path.clone()),
            (
                "signals",
                outcome
                    .alert
                    .signals
                    .iter()
                    .map(|hit| hit.code.clone())
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            ("latency_ms", outcome.latency_ms.to_string()),
        ],
    );

    if response.fully_frozen {
        logger.info(
            "suspended",
            &[(
                "pids",
                response
                    .suspended_pids()
                    .iter()
                    .map(|pid| pid.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            )],
        );
    } else {
        logger.error("suspend_failed", &[("errors", response.errors.join(" | "))]);
    }

    for step in &response.steps {
        if logger.is_verbose() {
            logger.info("response_step", &[("step", artifacts::describe_step(step))]);
        }
    }

    match &outcome.artifacts {
        Some(report) => logger.info(
            "artifacts",
            &[
                ("dir", report.directory.display().to_string()),
                ("dump_bytes", report.dump_bytes.to_string()),
                ("key_candidates", report.candidate_count.to_string()),
                ("incident", report.incident_path.display().to_string()),
                (
                    "key_candidates_file",
                    report.key_candidates_path.display().to_string(),
                ),
            ],
        ),
        None => logger.error(
            "artifacts_missing",
            &[(
                "detail",
                outcome
                    .artifact_error
                    .clone()
                    .unwrap_or_else(|| "no quarantine directory".to_string()),
            )],
        ),
    }

    if !response.errors.is_empty() {
        logger.warn(
            "response_errors",
            &[("errors", response.errors.join(" | "))],
        );
    }
}

/// Current wall-clock milliseconds.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Directory of the running executable, used by tooling and the installer.
pub fn executable_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(PathBuf::from))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_ms_moves_forward() {
        let first = now_ms();
        std::thread::sleep(Duration::from_millis(2));
        assert!(now_ms() >= first);
    }

    #[test]
    fn executable_dir_exists_for_test_binary() {
        let dir = executable_dir().expect("exe dir");
        assert!(dir.is_dir());
    }

    #[test]
    fn status_snapshot_defaults_are_valid() {
        let snapshot = blackwall_core::ipc::StatusSnapshot {
            protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            protected: true,
            host_isolated: false,
            uptime_secs: 0,
            frozen_processes: Vec::new(),
            active_alerts: 0,
            watched_directories: Vec::new(),
            captured_at_ms: 0,
        };
        assert_eq!(
            snapshot.protocol_version,
            blackwall_core::ipc::PROTOCOL_VERSION
        );
    }
}
