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
mod app_update;
mod artifacts;
mod authz;
mod canary_deploy;
mod canary_guard;
mod cli;
mod config;
mod decoy_guard;
mod doctor;
mod dumper;
mod etw;
mod exclusions;
mod firewall;
mod flt_port;
mod freezer;
mod hygiene;
mod install_layout;
mod instance;
mod intel;
mod isolation;
mod logging;
mod pipe_audit;
mod pipe_probe;
mod pipe_server;
mod preflight;
mod recover_cli;
mod runtime;
mod scm_hardening;
mod shutdown;
mod sockets;
mod space_probe;
mod support_bundle;
mod watchdog;
mod watcher;
mod wfp;
mod whitelist;

#[cfg(windows)]
mod service;
mod session_launch;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use blackwall_core::crash::CrashLedger;
use blackwall_core::scorer::Signal;
use blackwall_core::singleton::InstanceCheck;
use blackwall_core::traits::{FileAction, FileEvent, FsWatcher, ProcessId};

use action_service::{ActionDispatcher, ServiceState};
use allowlist::AllowlistStore;
use cli::CliOptions;
use config::ServiceConfig;
use etw::{EtwOutcome, EtwProcessor};
use flt_port::{FltPortHandle, KernelEventQueue, PolicyRequest, PortCounters};
use intel::IntelService;
use logging::Logger;
use runtime::{DetectionOutcome, EventVerdict, IntelVerdict, Runtime, RuntimeConfig};
use watchdog::{DecoySpawner, KillAttribution, KillAttributor, WatchdogEvent, WatchdogSupervisor};

/// The concrete service state used by this build.
type Service = ServiceState<freezer::PlatformProcessControl, wfp::PlatformNetworkIsolator>;

/// Exit code for a configuration error.
const EXIT_CONFIG: u8 = 2;
/// `--pipe-selfcheck`: somebody else is serving one of our pipe names.
const EXIT_PIPE_SQUATTED: u8 = 3;
/// `--pipe-selfcheck`: no lane could be probed (no named pipes on this platform).
const EXIT_PIPE_UNCHECKED: u8 = 4;
/// `--ipc-lane-audit`: no lane answered this product (nobody serves it, or it accepted and
/// said nothing).
const EXIT_IPC_LANE_UNSERVED: u8 = 5;

/// How often the `memory` line is written while the service idles.
///
/// Five minutes, not the 30 s of `state_caps`: a memory budget is a fact that changes when a
/// feature loads, not an event stream, and a run of weeks must not spend its 8 MiB log on it.
const MEMORY_LOG_INTERVAL_S: u64 = 300;

/// `--intel-rules-check <INTEL_DIR>`: load the installed rule bundle the way a start-up does.
///
/// Exit code is 0 whenever the answer is one the caller can read (including "the built-in
/// rules are in use"); the document says which. A rollback is reported, not hidden: it
/// changed the installation.
fn print_intel_rules_check(intel_dir: &std::path::Path) -> u8 {
    let active = intel_dir.join(blackwall_intel::RULES_SUBDIR);
    let load = blackwall_intel::load_active_bundle(&active);
    println!("intel_dir={}", intel_dir.display());
    println!("active_dir={}", active.display());
    println!("{}", load.summary());
    println!("rules={}", load.rules);
    println!("engine={}", load.engine.is_some());
    for warning in &load.warnings {
        println!("warning={}", warning.replace(['\r', '\n'], " "));
    }
    0
}

/// `--decoy-heal-check <DIR>`: the self-heal decision for one folder, applied.
///
/// Exit code 0 whatever the decision: the document says what happened, and "nothing was
/// missing" is a good answer, not a failure.
fn decoy_heal_check(directory: &Path, json_output: bool) -> u8 {
    let now = now_ms();
    let mut guard = decoy_guard::DecoyGuard::new();
    let report = guard.inspect(directory, now, canary_deploy::deploy_canaries);
    if json_output {
        let document = serde_json::json!({
            "directory": report.directory.display().to_string(),
            "healed": report.healed.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "withheld": report.withheld.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            // Hardening wave 19: a decoy that was on disk but could not do its job.
            "damaged": report
                .damaged
                .iter()
                .map(|(path, problem)| serde_json::json!({
                    "path": path.display().to_string(),
                    "problem": problem,
                }))
                .collect::<Vec<_>>(),
            "repaired": report.repaired.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "reason": report.reason,
            "errors": report.errors,
            "decoys_present_after": canary_deploy::canary_paths(directory)
                .iter()
                .filter(|path| path.is_file())
                .count(),
        });
        match serde_json::to_string_pretty(&document) {
            Ok(text) => println!("{text}"),
            Err(err) => {
                eprintln!("[svc] cannot serialise the decoy report: {err}");
                return EXIT_CONFIG;
            }
        }
    } else {
        println!("directory={}", report.directory.display());
        println!("{}", report.summary());
        for path in &report.healed {
            println!("healed={}", path.display());
        }
        for path in &report.withheld {
            println!("withheld={}", path.display());
        }
        for (path, problem) in &report.damaged {
            println!("damaged={}:{problem}", path.display());
        }
        for path in &report.repaired {
            println!("repaired={}", path.display());
        }
        for error in &report.errors {
            println!("error={}", error.replace(['\r', '\n'], " "));
        }
        println!(
            "decoys_present_after={}",
            canary_deploy::canary_paths(directory)
                .iter()
                .filter(|path| path.is_file())
                .count()
        );
    }
    0
}

/// `--exclusion-check <IMAGE>`: the never-freeze verdict for one path.
fn exclusion_check(image: &Path, json_output: bool) -> u8 {
    let table = exclusions::ExclusionTable::for_this_process();
    let verdict = table.classify(image);
    let reason = verdict.map(exclusions::Exclusion::reason).unwrap_or("-");
    if json_output {
        let document = serde_json::json!({
            "image": image.display().to_string(),
            "excluded": verdict.is_some(),
            "reason": reason,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&document).unwrap_or_default()
        );
    } else {
        println!("image={}", image.display());
        println!("excluded={}", verdict.is_some());
        println!("reason={reason}");
    }
    0
}

/// `--allowlist-check <IMAGE>`: what the allowlist says about one image.
///
/// The verdict the detection fast path uses, printed without a running service. A path that
/// was allowlisted for one binary must not vouch for another one at the same path
/// ([`AllowlistMatch::HashMismatch`]), and this is how CI can prove it on a real NTFS volume
/// (hardening wave 6).
fn allowlist_check(image: &Path, list_file: &Path, json_output: bool) -> u8 {
    let store = AllowlistStore::load(Some(list_file.to_path_buf()));
    let verdict = store.check(image);
    let listed = store.contains(image);
    // A file that could not be read is the answer to "why is this program frozen even though
    // I cleared it" more often than the digest is: say it here, in the one-shot a support
    // engineer runs on the user's machine (wave 21 — the read has a size ceiling now).
    let load_error = store.load_error().map(|error| error.to_string());
    let (expected, actual) = match &verdict {
        crate::allowlist::AllowlistMatch::HashMismatch { expected, actual } => {
            (expected.clone(), actual.clone())
        }
        crate::allowlist::AllowlistMatch::Verified { sha256 } => (sha256.clone(), sha256.clone()),
        _ => ("-".to_string(), "-".to_string()),
    };
    // The same explanation `incident.json` carries, available before an incident exists —
    // this is where a user (or a support engineer) asks "is this Chrome, or is this
    // something else?" while the answer is still cheap to act on (wave 9).
    let signature = if whitelist::available() {
        match whitelist::verify_authenticode(image) {
            whitelist::Verdict::Signed => "signed",
            whitelist::Verdict::Unsigned => "unsigned",
            whitelist::Verdict::Unknown => "unknown",
        }
    } else {
        "unavailable"
    };
    let triage = match &verdict {
        crate::allowlist::AllowlistMatch::HashMismatch { expected, actual } => {
            let entry = store.entry_for(image);
            Some(crate::allowlist::MismatchTriage::build(
                image.display().to_string(),
                expected,
                actual,
                entry.as_ref(),
                signature,
                blackwall_core::retention::now_ms(),
            ))
        }
        _ => None,
    };
    if json_output {
        let document = serde_json::json!({
            "image": image.display().to_string(),
            "allowlist_file": list_file.display().to_string(),
            "listed": listed,
            "status": verdict.label(),
            "load_error": load_error,
            "bypass": verdict.bypasses(),
            "expected_sha256": expected,
            "actual_sha256": actual,
            "signature": signature,
            "approved_at_ms": triage.as_ref().and_then(|triage| triage.approved_at_ms),
            "approval_age_days": triage.as_ref().and_then(|triage| triage.approval_age_days),
            "likely_update": triage.as_ref().map(|triage| triage.likely_update),
            "evidence": triage.as_ref().map(|triage| triage.evidence.clone()),
            "if_update": triage.as_ref().map(|triage| triage.if_update.clone()),
            "if_not_update": triage.as_ref().map(|triage| triage.if_not_update.clone()),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&document).unwrap_or_default()
        );
    } else {
        println!("image={}", image.display());
        println!("allowlist_file={}", list_file.display());
        println!("listed={listed}");
        println!("status={}", verdict.label());
        println!("load_error={}", load_error.as_deref().unwrap_or("-"));
        println!("bypass={}", verdict.bypasses());
        println!("expected_sha256={expected}");
        println!("actual_sha256={actual}");
        println!("signature={signature}");
        if let Some(triage) = &triage {
            println!("likely_update={}", triage.likely_update);
            if let Some(at) = triage.approved_at_ms {
                println!("approved_at_ms={at}");
            }
            if let Some(days) = triage.approval_age_days {
                println!("approval_age_days={days}");
            }
            for line in &triage.evidence {
                println!("evidence={line}");
            }
            for line in &triage.if_update {
                println!("if_update={line}");
            }
            for line in &triage.if_not_update {
                println!("if_not_update={line}");
            }
        }
    }
    0
}

/// `--harden-data-acl`: apply the data-folder descriptor and report what the file system says.
///
/// Exit codes: `0` every folder now carries [`install_layout::DATA_FOLDER_SDDL`], `1` at least one
/// does not (the report names the entry or the owner), `3` when this build cannot read a Windows
/// security descriptor. The installer treats a non-zero answer as a failed install on purpose: a
/// data folder a standard user can write to is a defect, not a warning (issue #8).
fn harden_data_acl(options: &CliOptions) -> u8 {
    let root = config::data_dir_from(options);
    let outcomes = install_layout::harden_data_folders(&root);
    let mut failed = 0usize;
    for outcome in &outcomes {
        let detail = outcome.detail();
        let problems = outcome
            .acl
            .as_ref()
            .map(|acl| acl.violations())
            .unwrap_or_default();
        println!(
            "[acl] {} {} {}",
            outcome.path.display(),
            if outcome.is_hardened() { "OK" } else { "FAIL" },
            detail
        );
        for problem in &problems {
            println!("[acl]   {}", problem);
        }
        if !outcome.is_hardened() {
            failed += 1;
        }
    }
    println!(
        "[acl] RESULT: {} folders={} failed={} sddl={}",
        if failed == 0 { "PASS" } else { "FAIL" },
        outcomes.len(),
        failed,
        install_layout::DATA_FOLDER_SDDL
    );
    if failed == 0 {
        0
    } else if outcomes.iter().all(|outcome| outcome.acl.is_none()) && cfg!(not(windows)) {
        3
    } else {
        1
    }
}

/// `--pipe-selfcheck`: who holds `\\.\pipe\BlackWallIPC` and `\\.\pipe\BlackWallIPCControl`.
///
/// The start-up claim of hardening wave 18, asked as a one-shot. A named pipe is created by
/// whoever asks for the name first, so a program that is not the service can be its only
/// server — and until wave 18 nothing said so: no log line, no check, no evidence a user could
/// send to support. The service now logs `ipc_pipe_squatted` at start-up; this is the same
/// question asked without starting one.
///
/// Exit codes are part of the contract (the Windows smoke asserts them):
///
/// * `0` — every lane is free or served by this product (this process or another copy),
/// * `3` — somebody else is holding a lane (the code the tray answers when it refuses an
///   impostor's snapshot),
/// * `4` — no lane could be probed at all (named pipes are a Windows feature), which is never
///   reported as `0`: "not checked" is not "fine".
fn pipe_selfcheck(json_output: bool, out: Option<&Path>) -> u8 {
    use pipe_probe::LaneState;

    let probes = pipe_probe::probe_lanes();
    let squatted = probes
        .iter()
        .filter(|probe| probe.state.is_impostor())
        .count();
    let unknown = probes
        .iter()
        .filter(|probe| probe.state == LaneState::Unknown)
        .count();
    let code = if squatted > 0 {
        EXIT_PIPE_SQUATTED
    } else if probes.is_empty() || unknown == probes.len() {
        EXIT_PIPE_UNCHECKED
    } else {
        0
    };

    let text = if json_output {
        format!("{}\n", pipe_probe::json_document(&probes))
    } else {
        let mut document = String::new();
        document.push_str(&format!(
            "pipe-selfcheck our_pid={} our_image={}\n",
            std::process::id(),
            pipe_probe::our_image()
                .map(|image| image.display().to_string())
                .unwrap_or_else(|| "unknown".to_string())
        ));
        for probe in &probes {
            document.push_str(&format!(
                "lane {} pipe={} state={}",
                probe.lane,
                probe.pipe,
                probe.state.name()
            ));
            if let Some(holder) = &probe.holder {
                document.push_str(&format!(
                    " holder_pid={} holder_image={} holder_elevated={}",
                    holder.pid,
                    holder.image_label(),
                    match holder.elevated {
                        Some(true) => "true",
                        Some(false) => "false",
                        None => "unknown",
                    }
                ));
            }
            if !probe.detail.is_empty() {
                document.push_str(&format!(
                    " detail={}",
                    probe.detail.replace(['\r', '\n'], " ")
                ));
            }
            document.push('\n');
        }
        document.push_str(&format!(
            "result squatted={} unknown={} lanes={}\n",
            squatted,
            unknown,
            probes.len()
        ));
        document
    };

    match out {
        Some(path) => match crate::doctor::write_report(path, &text) {
            // The document went where the caller asked; its exit code still says what it says.
            Ok(()) => code,
            Err(err) => {
                eprintln!(
                    "pipe_selfcheck_out_failed path={} error={err}",
                    path.display()
                );
                code.max(EXIT_CONFIG)
            }
        },
        None => {
            print!("{text}");
            code
        }
    }
}

/// `--ipc-lane-audit`: ask both lanes the client's question once, and record it.
///
/// This is the same [`pipe_audit::cycle`] the service runs every minute — not a copy of its
/// logic — so a green line here and `ipc_pipe_squatted` in a service log cannot disagree. It
/// exists for the two readers who cannot wait a minute: the Windows smoke (which has to prove
/// the audit on a real runner) and a user whose tray cannot reach the service.
///
/// Exit codes, as a contract with the smoke:
///
/// * `0` — this product serves and answers both lanes,
/// * `3` — another program answered a lane (`EXIT_PIPE_SQUATTED`, the tray's own refusal code),
/// * `5` — no lane answered this product (nobody serves it, or it accepted and said nothing),
/// * `4` — the platform could not be asked (there are no named pipes here), never `0`.
fn ipc_lane_audit(data_dir: &Path, json_output: bool, out: Option<&Path>) -> u8 {
    let path = pipe_audit::path_in(data_dir);
    let (file, notices) =
        pipe_audit::cycle(&path, pipe_audit::now_ms(), 1, &pipe_audit::real_samples);

    let squatted = file
        .lanes
        .iter()
        .filter(|record| {
            record
                .verdict_word()
                .is_some_and(|verdict| verdict.is_impostor())
        })
        .count();
    let unchecked = file
        .lanes
        .iter()
        .filter(|record| record.verdict == "unchecked")
        .count();
    let unserved = file
        .lanes
        .iter()
        .filter(|record| {
            record
                .verdict_word()
                .is_some_and(|verdict| verdict.is_unreachable())
        })
        .count();
    let code = if squatted > 0 {
        EXIT_PIPE_SQUATTED
    } else if !file.lanes.is_empty() && unchecked == file.lanes.len() {
        EXIT_PIPE_UNCHECKED
    } else if unserved > 0 {
        EXIT_IPC_LANE_UNSERVED
    } else {
        0
    };

    let words: Vec<String> = notices.iter().map(notice_word).collect();
    let text = if json_output {
        let mut document = serde_json::to_value(&file).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(object) = document.as_object_mut() {
            object.insert("notices".to_string(), serde_json::json!(words));
            object.insert(
                "record".to_string(),
                serde_json::json!(path.display().to_string()),
            );
        }
        format!(
            "{}\n",
            serde_json::to_string_pretty(&document).unwrap_or_default()
        )
    } else {
        let mut document = format!(
            "ipc-lane-audit record={} updated_ms={} interval_s={} cycles={}\n",
            path.display(),
            file.updated_ms,
            file.interval_s,
            file.cycles
        );
        for record in &file.lanes {
            document.push_str(&format!(
                "lane {} pipe={} verdict={} served={}/{} cycles={}",
                record.lane,
                record.pipe,
                record.verdict,
                record.served,
                record.samples,
                record.cycles
            ));
            if let Some(pid) = record.holder_pid {
                document.push_str(&format!(
                    " holder_pid={} holder_image={} holder_elevated={}",
                    pid,
                    record.holder_image.clone().unwrap_or_default(),
                    match record.holder_elevated {
                        Some(true) => "true",
                        Some(false) => "false",
                        None => "unknown",
                    }
                ));
            }
            if let Some(squat_ms) = record.last_squat_ms {
                document.push_str(&format!(" last_squat_ms={squat_ms}"));
            }
            document.push_str(&format!(
                " detail={}\n",
                record.detail.replace(['\r', '\n'], " ")
            ));
        }
        document.push_str(&format!(
            "result squatted={} unserved={} unchecked={} notices={:?}\n",
            squatted, unserved, unchecked, words
        ));
        // The history, not only the current state (wave 21): a stranger that answered between
        // two runs of this tool leaves no other trace on the machine.
        document.push_str(&format!("history squats={}\n", file.squats.len()));
        for event in &file.squats {
            document.push_str(&format!(
                "  squat lane={} pid={} image={} elevated={} at_ms={}\n",
                event.lane,
                event.pid,
                event.image,
                match event.elevated {
                    Some(true) => "true",
                    Some(false) => "false",
                    None => "unknown",
                },
                event.at_ms
            ));
        }
        document
    };

    match out {
        Some(target) => match crate::doctor::write_report(target, &text) {
            Ok(()) => code,
            Err(err) => {
                eprintln!(
                    "ipc_lane_audit_out_failed path={} error={err}",
                    target.display()
                );
                code.max(EXIT_CONFIG)
            }
        },
        None => {
            print!("{text}");
            code
        }
    }
}

/// One word for a [`pipe_audit::Notice`], for `--ipc-lane-audit`'s report and the smoke log.
fn notice_word(notice: &pipe_audit::Notice) -> String {
    match notice {
        pipe_audit::Notice::Squatted { lane, cycles, .. } => format!("squatted:{lane}:{cycles}"),
        pipe_audit::Notice::Vacant { lane, cycles } => format!("vacant:{lane}:{cycles}"),
        pipe_audit::Notice::Silent { lane, cycles, .. } => format!("silent:{lane}:{cycles}"),
        pipe_audit::Notice::Unverified { lane, cycles } => format!("unverified:{lane}:{cycles}"),
        pipe_audit::Notice::Busy { lane, cycles } => format!("busy:{lane}:{cycles}"),
        pipe_audit::Notice::Unchecked { lane, cycles, .. } => format!("unchecked:{lane}:{cycles}"),
        pipe_audit::Notice::Recovered {
            lane, after_cycles, ..
        } => format!("recovered:{lane}:{after_cycles}"),
        pipe_audit::Notice::RecordPreserved { kept_at, .. } => format!(
            "preserved:record:{}",
            kept_at.as_deref().unwrap_or("failed")
        ),
    }
}

/// What one `--status-frame-load` run measured.
///
/// Every field is measured, none is estimated: `unfitted_bytes` is what the unfitted reply
/// would have been (from [`blackwall_core::ipc::IpcError::FrameTooLarge`] or the real
/// serialisation), `fitted_bytes` is the frame that would have gone on the wire, and `dropped`
/// is the number the tray reads as `frozen_truncated`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FrameLoadReport {
    records: usize,
    path_chars: usize,
    cap: usize,
    unfitted_bytes: usize,
    fitted_bytes: usize,
    dropped: usize,
    decoded: bool,
    protected: bool,
    truncated_field: u32,
    elapsed_ms: u128,
}

impl FrameLoadReport {
    /// `true` when the fitted reply is a whole, decodable, honest frame under the budget.
    fn is_honest(&self) -> bool {
        self.decoded
            && self.protected
            && self.fitted_bytes
                <= blackwall_core::ipc::FRAME_HEADER_LEN + blackwall_core::ipc::MAX_FRAME_BYTES
            && self.dropped == self.truncated_field as usize
    }
}

/// Builds a synthetic status snapshot and runs the reply through `fit_status_frame`.
///
/// The snapshot is **synthetic**: no process is frozen by this call, and the report says so.
/// It exists because the alternative — freezing thousands of real processes on a runner — is
/// not a test anybody should run, and because the question ("does the trim say how much it
/// dropped, and does the shield survive it?") is a property of the function, not of the
/// machine.
fn measure_status_frame_load(records: usize, path_chars: usize) -> FrameLoadReport {
    use blackwall_core::ipc::{fit_status_frame, IpcMessage};

    let snapshot = load_snapshot(records, path_chars);
    let unfitted_bytes = match IpcMessage::Status(snapshot.clone()).to_frame() {
        Ok(frame) => frame.len(),
        Err(blackwall_core::ipc::IpcError::FrameTooLarge { size, .. }) => size,
        Err(_) => 0,
    };

    let started = std::time::Instant::now();
    let (frame, dropped) = match fit_status_frame(&snapshot) {
        Ok(fitted) => fitted,
        // A frame that cannot be made to fit even empty is a failure of the guard itself; the
        // report says so instead of pretending.
        Err(_) => (Vec::new(), u32::MAX),
    };
    let elapsed_ms = started.elapsed().as_millis();

    let mut decoded = false;
    let mut protected = false;
    let mut truncated_field = 0u32;
    if !frame.is_empty() {
        if let Ok(Some((IpcMessage::Status(fitted), _))) = IpcMessage::from_frame(&frame) {
            decoded = true;
            protected = fitted.protected;
            truncated_field = fitted.frozen_truncated;
        }
    }

    FrameLoadReport {
        records,
        path_chars,
        cap: runtime::MAX_FROZEN_RECORDS,
        unfitted_bytes,
        fitted_bytes: frame.len(),
        dropped: dropped as usize,
        decoded,
        protected,
        truncated_field,
        elapsed_ms,
    }
}

/// The synthetic snapshot [`measure_status_frame_load`] fits into one frame.
///
/// Path length is a parameter because the two ways to blow the budget are different: many
/// records with short paths (a mass freeze), or few records with absurd paths (a deep folder
/// tree). Wave 18 shortens paths before dropping records, so both exist.
fn load_snapshot(records: usize, path_chars: usize) -> blackwall_core::ipc::StatusSnapshot {
    use blackwall_core::ipc::{FrozenProcess, StatusSnapshot};

    let filler = "d".repeat(path_chars.saturating_sub(24));
    StatusSnapshot {
        protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
        service_version: env!("CARGO_PKG_VERSION").to_string(),
        protected: true,
        host_isolated: false,
        uptime_secs: 86_400,
        frozen_processes: (0..records)
            .map(|index| FrozenProcess {
                pid: 1_000 + index as u32,
                group_id: u64::from(index as u32),
                image_path: format!(r"C:\{filler}\sim-{index}.exe"),
                score: 100,
                frozen_at_ms: 1_000 + index as u64,
                dump_path: Some(format!(r"C:\{filler}\dumps\sim-{index}.bin")),
                quarantine_dir: None,
                suspended: true,
            })
            .collect(),
        active_alerts: 0,
        watched_directories: (0..8)
            .map(|index| format!(r"D:\{filler}\protected-{index}"))
            .collect(),
        captured_at_ms: 0,
        frozen_truncated: 0,
    }
}

/// `--status-frame-load <N>`: the frame budget measured at the product's own caps.
///
/// Exit `0` when the fitted reply is whole, decodable, still says `protected=true` and reports
/// exactly as many dropped records as it left out; `1` otherwise. A measurement that cannot
/// answer is a failure of the guard, not a curiosity.
fn status_frame_load(
    records: usize,
    path_chars: usize,
    json_output: bool,
    out: Option<&Path>,
) -> u8 {
    let report = measure_status_frame_load(records, path_chars);
    let code = if report.is_honest() { 0 } else { 1 };
    let text = if json_output {
        format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "synthetic": true,
                "note": "no process is frozen by this measurement; the snapshot is invented",
                "records": report.records,
                "record_cap": report.cap,
                "path_chars": report.path_chars,
                "budget_bytes": blackwall_core::ipc::MAX_FRAME_BYTES,
                "unfitted_bytes": report.unfitted_bytes,
                "fitted_bytes": report.fitted_bytes,
                "dropped": report.dropped,
                "frozen_truncated": report.truncated_field,
                "decoded": report.decoded,
                "protected": report.protected,
                "honest": report.is_honest(),
                "elapsed_ms": report.elapsed_ms,
            }))
            .unwrap_or_default()
        )
    } else {
        format!(
            "status-frame-load synthetic=true records={} record_cap={} path_chars={} \
             budget_bytes={} unfitted_bytes={} fitted_bytes={} dropped={} frozen_truncated={} \
             decoded={} protected={} elapsed_ms={} result={}\n",
            report.records,
            report.cap,
            report.path_chars,
            blackwall_core::ipc::MAX_FRAME_BYTES,
            report.unfitted_bytes,
            report.fitted_bytes,
            report.dropped,
            report.truncated_field,
            report.decoded,
            report.protected,
            report.elapsed_ms,
            if report.is_honest() { "PASS" } else { "FAIL" }
        )
    };

    match out {
        Some(target) => match crate::doctor::write_report(target, &text) {
            Ok(()) => code,
            Err(err) => {
                eprintln!(
                    "status_frame_load_out_failed path={} error={err}",
                    target.display()
                );
                EXIT_CONFIG
            }
        },
        None => {
            print!("{text}");
            code
        }
    }
}

/// `--allowlist-remove <PATH>`: drop one path's decision from the allowlist file.
///
/// The logic lives in [`crate::allowlist::remove_from_file`] so it is the same parser,
/// comparison and atomic write the running service uses; this function only reports it. Exit
/// code 0 means "the answer is readable" — including "that path was not listed" (a script
/// that removes twice must not fail the second time), 2 means the file itself could not be
/// read or written and nothing was changed.
///
/// `--out <PATH>` writes the same document stdout would carry to a file instead, atomically.
/// That is not a convenience: the tray's `[허용 목록에서 제거]` button is a **named-pipe-less**
/// elevated child (`ShellExecuteExW runas`) for a standard user, and the only way it can learn
/// *what* happened — removed, not listed, no file, damaged file — is a file it can read back
/// under the same link and size guard as the elevated doctor (hardening wave 14, KH-111).
fn allowlist_remove(image: &Path, list_file: &Path, json_output: bool, out: Option<&Path>) -> u8 {
    let outcome = match crate::allowlist::remove_from_file(list_file, image) {
        Ok(outcome) => outcome,
        Err(reason) => {
            if json_output {
                let document = serde_json::json!({
                    "image": image.display().to_string(),
                    "allowlist_file": list_file.display().to_string(),
                    "status": "unreadable",
                    "removed": false,
                    "error": reason,
                });
                let text = serde_json::to_string_pretty(&document).unwrap_or_default();
                if !emit_report(&text, out) {
                    return EXIT_CONFIG;
                }
            } else {
                eprintln!("allowlist_remove status=unreadable error={reason}");
                eprintln!(
                    "nothing was changed: a file that cannot be read is not overwritten. Run \
                     `blackwall-svc --doctor --repair` to set a damaged allowlist aside (a copy \
                     is kept) and start a clean one."
                );
                if let Some(path) = out {
                    let text = format!(
                        "image={}\nallowlist_file={}\nstatus=unreadable\nremoved=false\nerror={reason}\n",
                        image.display(),
                        list_file.display()
                    );
                    if !emit_report(&text, Some(path)) {
                        return EXIT_CONFIG;
                    }
                }
            }
            return EXIT_CONFIG;
        }
    };

    let status = if outcome.removed_something() {
        "removed"
    } else if outcome.file_existed {
        "not_listed"
    } else {
        "no_file"
    };
    let text = if json_output {
        let removed = outcome.removed.as_ref();
        let document = serde_json::json!({
            "image": image.display().to_string(),
            "allowlist_file": list_file.display().to_string(),
            "status": status,
            "listed": outcome.removed.is_some(),
            "removed": outcome.removed_something(),
            "entries": outcome.remaining,
            "removed_sha256": removed.and_then(|entry| entry.sha256.clone()),
            "removed_added_at_ms": removed.map(|entry| entry.added_at_ms),
            "notes": outcome.notes,
        });
        serde_json::to_string_pretty(&document).unwrap_or_default()
    } else {
        let mut text = String::new();
        text.push_str(&format!("image={}\n", image.display()));
        text.push_str(&format!("allowlist_file={}\n", list_file.display()));
        text.push_str(&format!("status={status}\n"));
        text.push_str(&format!("removed={}\n", outcome.removed_something()));
        text.push_str(&format!("entries={}\n", outcome.remaining));
        if let Some(entry) = &outcome.removed {
            text.push_str(&format!(
                "removed_sha256={}\n",
                entry.sha256.as_deref().unwrap_or("-")
            ));
            text.push_str(&format!("removed_added_at_ms={}\n", entry.added_at_ms));
        }
        for note in &outcome.notes {
            text.push_str(&format!("note={note}\n"));
        }
        if !outcome.removed_something() {
            text.push_str(
                "nothing to remove: this path has no allowlist decision (the file was left \
                 untouched)\n",
            );
        }
        text
    };
    if !emit_report(&text, out) {
        return crate::recover_cli::EXIT_USAGE;
    }
    0
}

/// Writes one report to `out` (atomically) or stdout; `false` when the file could not be
/// written (the caller turns that into a non-zero exit code).
fn emit_report(text: &str, out: Option<&Path>) -> bool {
    match out {
        Some(path) => match crate::doctor::write_report(path, text) {
            Ok(()) => true,
            Err(err) => {
                eprintln!("[svc] cannot write {}: {err}", path.display());
                false
            }
        },
        None => {
            println!("{text}");
            true
        }
    }
}

/// `--service-hardening`: apply (or read back) the SCM recovery contract.
///
/// The plan is printed either way, so a host without the service (a CI runner, a Linux build,
/// a binary that runs only in console mode) still shows what BlackWall asks the SCM for. Exit
/// code is always 0: this is a report, and an absent service is a normal answer.
/// The tray installed beside this executable.
fn tray_image() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("blackwall-tray.exe")))
        .unwrap_or_else(|| PathBuf::from("blackwall-tray.exe"))
}

fn service_hardening(service_name: &str, verify: bool) -> u8 {
    let plan = scm_hardening::RecoveryPlan::blackwall();
    let command = plan.sc_command(service_name);
    if verify {
        // Four honest answers, not one: not this platform, no such service, cannot read it, and
        // what it holds. `None` used to collapse them into "unavailable", which told a user
        // with a broken installation the same thing as a Linux build (hardening wave 7).
        match scm_hardening::query(service_name) {
            scm_hardening::RecoveryQuery::Configured(observed) => println!(
                "service_hardening status={} service={} matches={} difference={}",
                if observed.matches(&plan) {
                    "verified"
                } else {
                    "mismatch"
                },
                service_name,
                observed.matches(&plan),
                observed.difference(&plan)
            ),
            scm_hardening::RecoveryQuery::NotInstalled => println!(
                "service_hardening status=not_installed service={} (no service is registered, \
                 so the SCM holds no failure actions yet)",
                service_name
            ),
            scm_hardening::RecoveryQuery::Unreadable(reason) => println!(
                "service_hardening status=unreadable service={} reason={reason}",
                service_name
            ),
            scm_hardening::RecoveryQuery::WindowsOnly => println!(
                "service_hardening status=unavailable service={} (the SCM exists only on \
                 Windows)",
                service_name
            ),
        }
        println!("command={command}");
        return 0;
    }
    println!("{}", scm_hardening::apply(service_name));
    println!("command={command}");
    0
}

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

    // The emergency escape hatch. It runs before anything else can fail: no service, no
    // watch folder, no data directory, no pipe — just "remove our filters and say so".
    if options.unisolate {
        let config = ServiceConfig::for_maintenance(&options);
        let marker = isolation::IsolationMarker::new(&config.quarantine_root);
        // The engine state is read first: a stopped Base Filtering Engine is the one reason a
        // purge finds nothing while the host is not isolated, and it must be reported as that
        // rather than as a permission problem (hardening wave 10).
        let report = isolation::run_escape_with(
            &marker,
            &isolation::PlatformPurger,
            authz::process_is_elevated(),
            options.dry_run,
            now_ms(),
            &firewall::query(),
        );
        if options.json {
            println!("{}", report.json());
        } else {
            println!("{}", report.describe());
        }
        return ExitCode::from(report.exit_code());
    }

    // A retention pass without protection, for a quarantine that grew while nobody looked.
    if options.prune_only {
        return ExitCode::from(hygiene::run_prune_only(&options));
    }

    // The recovery assistant runs from the same binary so the installer ships one tool and
    // the user works with the quarantine folder they already have.
    if let Some(incident_dir) = options.recover_dir.clone() {
        let request = recover_cli::RecoverRequest {
            incident_dir,
            scan_dir: options.recover_scan_dir.clone(),
            dry_run: options.dry_run,
            json: options.json,
            output_dir: options.recover_output_dir.clone(),
            backup_dir: options.recover_backup_dir.clone(),
            accept_probable: options.accept_probable,
            extra_keys: options.recover_keys.clone(),
            overwrite: options.overwrite,
            on_conflict: options.on_conflict,
            only: options.recover_only.clone(),
            checkpoint: options.recover_checkpoint.clone(),
            resume: options.resume,
            progress_jsonl: options.progress_jsonl,
            stop_file: options.recover_stop_file.clone(),
            space_available: options.space_available,
        };
        return ExitCode::from(recover_cli::run(&request));
    }

    // The installed rule bundle, checked exactly as a start-up checks it (and rolled back if
    // it will not load). This is what the Windows smoke test drives to prove the rollback on
    // a real NTFS volume.
    if let Some(intel_dir) = options.intel_rules_check.clone() {
        return ExitCode::from(print_intel_rules_check(&intel_dir));
    }

    // One-shot: put back the decoys a protected folder lost, exactly as the loop does it.
    if let Some(directory) = options.decoy_heal_check.clone() {
        return ExitCode::from(decoy_heal_check(&directory, options.json));
    }

    // One-shot: would this image be excluded from freezing? The answer the runtime gives,
    // printed, so the table can be checked on a real Windows install without writing a decoy.
    if let Some(image) = options.exclusion_check.clone() {
        return ExitCode::from(exclusion_check(&image, options.json));
    }

    // One-shot: what the allowlist says about one image (the same verdict the fast path
    // uses). CI drives this to prove that a swapped binary loses the user's bypass.
    if let Some(image) = options.allowlist_check.clone() {
        let list_file = options
            .allowlist_file
            .clone()
            .unwrap_or_else(config::default_allowlist_path);
        return ExitCode::from(allowlist_check(&image, &list_file, options.json));
    }

    // One-shot: the data folder ACL, applied and read back (issue #8). The installer runs this
    // as a deferred custom action after `CreateFolders`, and a service start calls the same
    // function, so the package and the running service cannot disagree about the descriptor.
    if options.harden_data_acl {
        return ExitCode::from(harden_data_acl(&options));
    }

    // One-shot: who holds our pipe names right now (hardening wave 18). This asks exactly the
    // question the service's start-up claim asks, so the smoke and a user get the same answer
    // without a running service.
    if options.pipe_selfcheck {
        return ExitCode::from(pipe_selfcheck(options.json, options.out.as_deref()));
    }

    // One-shot: one audit cycle of both IPC lanes (hardening wave 20). The same function the
    // service loop calls, so the tool cannot pass while the service fails.
    if options.ipc_lane_audit {
        let data_dir = config::data_dir_from(&options);
        return ExitCode::from(ipc_lane_audit(
            &data_dir,
            options.json,
            options.out.as_deref(),
        ));
    }

    // One-shot: how big a status reply really gets, and what the 1 MiB budget does to it
    // (hardening wave 20).
    if let Some(records) = options.status_frame_load {
        return ExitCode::from(status_frame_load(
            records,
            options.frame_path_chars.unwrap_or(260),
            options.json,
            options.out.as_deref(),
        ));
    }

    // One-shot: one folder that says what this machine thinks (hardening wave 8).
    if let Some(directory) = options.support_bundle.clone() {
        return ExitCode::from(support_bundle::run(&options, &directory));
    }

    // One-shot: remove one decision from the allowlist file, atomically (hardening wave 7).
    if let Some(image) = options.allowlist_remove.clone() {
        let list_file = options
            .allowlist_file
            .clone()
            .unwrap_or_else(config::default_allowlist_path);
        return ExitCode::from(allowlist_remove(
            &image,
            &list_file,
            options.json,
            options.out.as_deref(),
        ));
    }

    // One-shot: start the tray on the interactive desktop (what the service does after an
    // upgrade), so the path can be exercised without one.
    if options.launch_tray {
        return match session_launch::launch_in_active_session(&tray_image()) {
            Ok(pid) => {
                println!("launch_tray status=started pid={pid}");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                println!("launch_tray status=failed reason={reason}");
                ExitCode::from(1)
            }
        };
    }

    // One-shot: what BlackWall asks the SCM to do after a failure (and, on Windows, applying
    // it to the installed service). The CI smoke asserts the ladder from this line.
    if options.service_hardening {
        #[cfg(windows)]
        let service_name = service::SERVICE_NAME;
        #[cfg(not(windows))]
        let service_name = "BlackWall";
        return ExitCode::from(service_hardening(
            service_name,
            options.service_hardening_verify,
        ));
    }

    // Self-diagnostics report and exit; they never start the protection loop.
    if options.doctor {
        return ExitCode::from(doctor::run(&options));
    }

    if options.feed_sync_only {
        return ExitCode::from(run_feed_sync_only(&options));
    }

    // Program (MSI) update one-shots (issue #5): check/stage, key generation, signing,
    // verification, and the post-install supervisor. They never start the protection loop.
    if let Some(code) = app_update::run_cli(&options) {
        return ExitCode::from(code);
    }

    // A decoy watchdog process: no detection, no files, no network. It exists so that an
    // attacker who goes after BlackWall has something harmless to kill (TDD 3.1).
    if options.decoy {
        return ExitCode::from(run_decoy(options.decoy_id, options.decoy_parent));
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
    // --console has no SCM to report to; the monitor still records the flush order, which is
    // what makes the console E2E and the CI smoke show the same `steps=n/7` as a service run.
    let flush = Arc::new(std::sync::Mutex::new(shutdown::ShutdownMonitor::begin(
        shutdown::StopReason::Stop,
        0,
    )));
    ExitCode::from(run_service_loop(&options, stop, flush))
}

/// Runs the detection loop until `stop` is set (or `--max-seconds` elapses).
///
/// Shared by `--console` and the SCM entry point. Returns the process exit code.
/// `--sync-feed-only`: one Tier 1 sync, report it, exit. No service loop, no watcher.
///
/// Used by the Windows smoke test to prove the offline fallback on a machine with no
/// network access (three attempts against a closed port, then `status=offline`, exit 0).
fn run_feed_sync_only(options: &CliOptions) -> u8 {
    let intel_dir = options
        .intel_dir
        .clone()
        .unwrap_or_else(config::default_intel_dir);
    let now = (now_ms() / 1_000) as i64;
    let service = IntelService::open_logged(
        intel_dir.clone(),
        now,
        now_ms(),
        Arc::new(Logger::stdout(options.verbose)),
    );
    if let Some(degraded) = service.degraded() {
        // The CLI path uses the same words the service log does, so a support bundle reads as one
        // story: the store is off, everything else is on.
        eprintln!("[sync] intel_degraded {}", degraded.summary());
    }
    let outcome = service.sync_tier1_over_tls(
        options.feed_sync_url.as_deref(),
        Duration::from_millis(options.feed_sync_timeout_ms),
        options.feed_sync_attempts,
        now,
    );
    println!(
        "[sync] intel_dir={} tls_supported={} {}",
        intel_dir.display(),
        blackwall_intel::transport::TlsHttpTransport::is_supported(),
        outcome.summary()
    );
    match outcome.status {
        intel::FeedSyncStatus::Error => 1,
        _ => 0,
    }
}

pub(crate) fn run_service_loop(
    options: &CliOptions,
    stop: Arc<AtomicBool>,
    flush: Arc<std::sync::Mutex<shutdown::ShutdownMonitor>>,
) -> u8 {
    // 0. Logging must never be the reason protection is not running. An unwritable log file
    //    used to end the process with EXIT_CONFIG, which the SCM then restarted into the same
    //    failure — a crash loop that left the PC unprotected. Falling back to the console
    //    keeps the protection loop alive and says what happened (KH-060).
    //
    //    The file is resolved once, here, from the same `config::effective_log_file` the
    //    doctor, the bundle and `--prune-only` use: `--log-file`, else `<data dir>\logs\
    //    blackwall-svc.log`, unless `--no-log-file`. An SCM-started service used to write no
    //    log at all (wave 9).
    let log_file = config::effective_log_file(options);
    let logger = match Logger::new(log_file.clone(), options.verbose) {
        Ok(logger) => Arc::new(logger),
        Err(err) => {
            eprintln!("[svc] cannot open log file: {err} — continuing with console logging only");
            let fallback = Arc::new(Logger::stdout(options.verbose));
            fallback.warn(
                "log_file_unavailable",
                &[
                    ("detail", err.to_string()),
                    ("fallback", "console only".to_string()),
                    (
                        "remediation",
                        "close the process holding the file or pass a writable --log-file"
                            .to_string(),
                    ),
                ],
            );
            fallback
        }
    };
    logger.info(
        "log_target",
        &[(
            "file",
            log_file
                .as_deref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "console only".to_string()),
        )],
    );

    let mut config = match ServiceConfig::from_cli(options) {
        Ok(config) => config,
        Err(message) => {
            logger.error("config_invalid", &[("detail", message)]);
            return EXIT_CONFIG;
        }
    };

    // The SCM recovery contract is re-asserted on every start (hardening wave 6, KH-086):
    // five restarts with growing delays, one-day reset, and a non-zero exit counted as a
    // failure. The installer asks for the first three; this makes the running service the
    // authority, so `sc failure` or a repair cannot silently leave protection one crash away
    // from staying dead. A failure here is a warning, never a start-up failure.
    #[cfg(windows)]
    if !options.console {
        let report = scm_hardening::apply(service::SERVICE_NAME);
        if report.contains("status=applied") {
            logger.info("service_recovery", &[("report", report)]);
        } else {
            logger.warn("service_recovery", &[("report", report)]);
        }
    }

    if let Err(err) = canary_deploy::ensure_directory(&config.quarantine_root) {
        logger.warn("quarantine_create_failed", &[("detail", err.to_string())]);
    }

    // 0a. The data folders' DACL, re-applied on every start (issue #8). The installer runs the
    //     same function as a deferred custom action, so this is not a second policy: it is the
    //     repair path for the three states the installer cannot cover — a data folder created by
    //     an older version, a `C:\ProgramData\BlackWall` a standard user pre-created (the owner
    //     can always rewrite a DACL, which is why the descriptor is applied, not just the
    //     entries), and someone having edited the ACL by hand. An SCM start only: a `--console`
    //     run points at a throwaway folder whose owners are the person running the test.
    if !options.console {
        let data_root = config::data_dir_from(options);
        let outcomes = install_layout::harden_data_folders(&data_root);
        let hardened = outcomes
            .iter()
            .filter(|outcome| outcome.is_hardened())
            .count();
        for outcome in &outcomes {
            if outcome.is_hardened() {
                continue;
            }
            let problems = outcome
                .acl
                .as_ref()
                .map(|acl| acl.violations().join("; "))
                .unwrap_or_default();
            logger.warn(
                "data_acl_unexpected",
                &[
                    ("path", outcome.path.display().to_string()),
                    ("detail", outcome.detail()),
                    ("violations", problems),
                    (
                        "remediation",
                        "the service re-applies the data folder ACL on every start; if this \
                         persists, an administrator must take ownership of the folder"
                            .to_string(),
                    ),
                ],
            );
        }
        logger.info(
            "data_acl_hardened",
            &[
                ("folders", format!("{hardened}/{}", outcomes.len())),
                ("sddl", install_layout::DATA_FOLDER_SDDL.to_string()),
                (
                    "detail",
                    "DACL protected from the parent's inherited ACEs; owner SYSTEM; \
                     SYSTEM/Administrators full, Users read+execute"
                        .to_string(),
                ),
            ],
        );
    }

    // 0b. One service per data folder. A duplicate exits **successfully** with a WARN so the
    //     SCM's failure/restart policy does not turn it into a restart storm; a stale lock
    //     (dead PID, reused PID, corrupt file) is reclaimed instead of blocking the start.
    let instance_guard = if options.allow_multiple {
        None
    } else {
        let image = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("blackwall-svc.exe"));
        match instance::acquire(&config, &image, &logger) {
            InstanceCheck::Duplicate { holder, .. } => {
                logger.warn(
                    "already_running",
                    &[
                        ("pid", holder.pid.to_string()),
                        (
                            "detail",
                            "this data folder is already protected by another BlackWall service"
                                .to_string(),
                        ),
                        (
                            "remediation",
                            "stop the other copy (sc stop BlackWall) or pass --allow-multiple"
                                .to_string(),
                        ),
                    ],
                );
                return 0;
            }
            other => other.guard(),
        }
    };

    // 0b2. Crash ledger: is this start the second, third, tenth restart of a service that
    //      keeps dying? Written *after* the instance lock (a duplicate start must never be
    //      able to make the running service look dead) and before the first piece of
    //      protection work (a crash in there is exactly what has to be counted). Every
    //      failure here is a warning: bookkeeping must never be the reason the PC is
    //      unprotected (KH-060).
    let crash_state_path = blackwall_core::crash::path_in(&config::data_dir_from(options));
    let (mut crash_ledger, crash_notes) = CrashLedger::load(&crash_state_path);
    for note in &crash_notes {
        logger.warn("crash_state_unreadable", &[("detail", note.clone())]);
    }
    let crash_report = crash_ledger.begin_start(now_ms());
    if let Some(started_at) = crash_report.previous_unclean_start_ms {
        logger.warn(
            "previous_run_unclean",
            &[
                ("previous_start_ms", started_at.to_string()),
                (
                    "detail",
                    "the previous run stopped without finishing its shutdown sequence (a crash, \
                     a forced kill or a power loss); protection starts again from here"
                        .to_string(),
                ),
                (
                    "unclean_in_window",
                    crash_report.unclean_in_window.to_string(),
                ),
            ],
        );
    }
    if crash_report.crash_loop {
        logger.warn(
            "crash_loop",
            &[
                ("unclean_exits", crash_report.unclean_in_window.to_string()),
                (
                    "window_s",
                    (blackwall_core::crash::CRASH_LOOP_WINDOW_MS / 1_000).to_string(),
                ),
                ("state_file", crash_state_path.display().to_string()),
                (
                    "detail",
                    "this service has been restarted after dying more than once inside the \
                     window; protection is starting but nothing is protected while it is not \
                     running"
                        .to_string(),
                ),
                (
                    "remediation",
                    "run blackwall-svc --doctor (the crash-loop check) and blackwall-svc \
                     --support-bundle <DIR>, then send the bundle: it names the last start, the \
                     log tail and the SCM recovery state"
                        .to_string(),
                ),
            ],
        );
    }
    match crash_ledger.save() {
        Ok(()) => logger.info("crash_state", &[("state", crash_ledger.state().describe())]),
        Err(err) => logger.warn(
            "crash_state_unwritable",
            &[
                ("path", crash_state_path.display().to_string()),
                ("detail", err.to_string()),
            ],
        ),
    }
    // Hardening wave 22: the ledger we could not read is beside its old name, not gone. The
    // load already said why (a `crash_state_unreadable` warning above); this says where the
    // bytes went, so the support bundle and the user can point at them.
    if let Some(preserved) = crash_ledger.preserved() {
        logger.warn(
            "crash_state_preserved",
            &[
                ("path", preserved.display().to_string()),
                (
                    "detail",
                    "the crash ledger this start could not use was kept beside the new one \
                     before it was rewritten"
                        .to_string(),
                ),
            ],
        );
    }

    // 0c. Did a previous run die while the host was isolated? The marker is the only trace it
    //     can leave, and any BlackWall filter that exists *before* this process installs one
    //     is stale by definition. Removing it here is what guarantees the user is never
    //     locked out of the internet by a crash (KH-061).
    let isolation_marker = isolation::IsolationMarker::new(&config.quarantine_root);
    let marker_read = isolation_marker.read();
    if marker_read.suggests_isolation() {
        match wfp::purge_blackwall_filters(false) {
            Ok(outcome) => logger.warn(
                "stale_isolation_cleared",
                &[
                    ("marker", isolation_marker.path().display().to_string()),
                    ("detail", marker_read.describe()),
                    ("filters_removed", outcome.removed().to_string()),
                    ("sublayer_removed", outcome.sublayer_removed.to_string()),
                    ("errors", outcome.failures.join(" | ")),
                ],
            ),
            Err(err) => logger.warn(
                "stale_isolation_purge_failed",
                &[
                    ("marker", isolation_marker.path().display().to_string()),
                    ("detail", err.to_string()),
                    (
                        "remediation",
                        "run blackwall-svc --unisolate from an elevated prompt".to_string(),
                    ),
                ],
            ),
        }
        match isolation_marker.clear() {
            Ok(_) => {}
            Err(err) => logger.warn(
                "isolation_marker_clear_failed",
                &[("detail", err.to_string())],
            ),
        }
    }

    // 0d. Preflight: every path the service writes to, with a remedy per finding. Nothing
    //     here stops the start (KH-062).
    let findings = preflight::check(&config, log_file.as_deref());
    preflight::report(&logger, &findings);

    // 0e. Two incidents and a hundred megabytes later: cap the dump by the free space now,
    //     not by the number the user typed six months ago.
    config.max_dump_bytes =
        preflight::dump_cap(&config.quarantine_root, config.max_dump_bytes, &logger);

    // 0f. Long-term hygiene before the first event, so a year of logs cannot bury the disk
    //     the next incident needs.
    let now_start = now_ms();
    hygiene::run(&config, log_file.as_deref(), None, now_start, &logger);
    let quota = hygiene::quota_summary(&config, log_file.as_deref());
    let quota_fields = [
        ("quota", quota.describe(&hygiene::policy())),
        (
            "over_quota",
            quota.over_quota(&hygiene::policy()).to_string(),
        ),
        ("disk_low", quota.disk_low(&hygiene::policy()).to_string()),
    ];
    if quota.over_quota(&hygiene::policy()) || quota.disk_low(&hygiene::policy()) {
        logger.warn("quota", &quota_fields);
    } else {
        logger.info("quota", &quota_fields);
    }

    // Folders that hold decoys: the watched ones plus the administrator's extra list.
    let mut decoy_dirs = config.watch_dirs.clone();
    if config.deploy_canaries {
        let (extra, problems) = config::extra_decoy_dirs(&config::data_dir_from(options));
        for problem in problems {
            logger.warn("decoy_dirs_problem", &[("detail", problem)]);
        }
        for dir in extra {
            if !decoy_dirs.contains(&dir) {
                decoy_dirs.push(dir);
            }
        }
        if decoy_dirs.len() > config.watch_dirs.len() {
            logger.info(
                "decoy_dirs",
                &[(
                    "extra",
                    (decoy_dirs.len() - config.watch_dirs.len()).to_string(),
                )],
            );
        }
    }

    // 1. Decoys first, so the watcher never sees a folder without canaries.
    let mut read_canary_ids: Vec<blackwall_core::read_canary::ReadCanaryId> = Vec::new();
    if config.deploy_canaries {
        for report in canary_deploy::deploy_canaries_into(&decoy_dirs) {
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
        // Phase 4 (Task 4-2): credential honey-tokens (`*.bw_rcanary`) beside the decoys.
        for report in canary_deploy::deploy_read_canaries_into(&decoy_dirs) {
            logger.info(
                "read_canaries_deployed",
                &[
                    ("directory", report.directory.display().to_string()),
                    ("created", report.created.len().to_string()),
                    ("existing", report.existing.len().to_string()),
                    ("errors", report.errors.len().to_string()),
                ],
            );
            for error in &report.errors {
                logger.warn("read_canary_deploy_error", &[("detail", error.clone())]);
            }
        }
        read_canary_ids = canary_deploy::read_canary_identities(&decoy_dirs);
    }

    // 2. Persistent allowlist ("false positive" decisions survive a restart).
    let allowlist = Arc::new(AllowlistStore::load(Some(config.allowlist_path.clone())));
    if let Some(error) = allowlist.load_error() {
        logger.warn("allowlist_unreadable", &[("detail", error.to_string())]);
    }

    // 3. OS layers + runtime.
    let mut control = freezer::PlatformProcessControl::new(config.max_dump_bytes);
    control.protect(std::process::id());
    // The decoys run from the watchdog folder: their name is BlackWall's own only there.
    blackwall_core::lineage::register_own_image_dir(&config.watchdog_dir);
    // Test harness only: a CI runner cannot click "resume" on itself, so its own process
    // chain is exempt (KH-064).
    for pid in &config.protected_pids {
        control.protect(*pid);
    }

    #[cfg(windows)]
    let filter: Box<dyn runtime::FastPathFilter> =
        Box::new(whitelist::ServiceFastPathFilter::new(allowlist.clone()));
    #[cfg(not(windows))]
    let filter: Box<dyn runtime::FastPathFilter> = Box::new(runtime::NoFastPathFilter);

    let mut runtime = Runtime::new(
        RuntimeConfig {
            quarantine_root: config.quarantine_root.clone(),
            max_dump_bytes: config.max_dump_bytes,
            protected_pids: std::iter::once(std::process::id())
                .chain(config.protected_pids.iter().copied())
                .collect(),
            // Bounded state for a service that runs for weeks (hardening wave 6).
            ..RuntimeConfig::new(config.quarantine_root.clone())
        },
        control,
        wfp::PlatformNetworkIsolator::new(),
        filter,
    );
    runtime.set_allowlist(allowlist.clone());
    // Phase 4 (Task 4-3): socket table for the exfiltration gate and the CI loopback hook.
    runtime.set_socket_inspector(Box::new(sockets::PlatformSocketInspector));
    runtime.set_exfil_loopback_port(options.test_exfil_loopback_port);
    runtime.set_protected_roots(decoy_dirs.clone());

    // 3b. Threat intelligence: Bloom filter in front of the SQLite IOC store, plus the
    //     compiled `yara-x` rule bundle. A damaged or unreadable database is repaired (a
    //     corrupt file is moved aside, never deleted) or — if it cannot be — the run continues
    //     in **degraded intel mode**: behavioural, canary, ETW, decoy and kernel protection
    //     keep running, the state is logged as `intel_degraded`, and a marker file tells
    //     `--doctor` and the Overview what is off (hardening wave 15).
    let intel = Arc::new(IntelService::open_logged(
        config.intel_dir.clone(),
        (now_ms() / 1_000) as i64,
        now_ms(),
        logger.clone(),
    ));

    // 3c. Optional Tier 1 feed sync over the real TLS transport (WinHTTP/Schannel on
    //     Windows). A failure is a warning, never a start-up failure: the local IOC set is
    //     the offline-first path, and a laptop that is on a plane must still be protected.
    if options.feed_sync {
        let outcome = intel.sync_tier1_over_tls(
            options.feed_sync_url.as_deref(),
            Duration::from_millis(options.feed_sync_timeout_ms),
            options.feed_sync_attempts,
            (now_ms() / 1_000) as i64,
        );
        let fields = [("detail", outcome.summary())];
        match outcome.status {
            intel::FeedSyncStatus::Ok | intel::FeedSyncStatus::NotModified => {
                logger.info("intel_sync", &fields)
            }
            _ => logger.warn("intel_sync_offline", &fields),
        }
    }
    runtime.set_intel(intel.clone());

    // 3d. Program (MSI) auto-update (issue #5). Two things happen here and nowhere else:
    //     the hand-off left by a previous upgrade is reconciled, and the runtime is told where
    //     that marker lives so the installer is not mistaken for an attacker while it runs.
    let app_update_paths = app_update::AppUpdatePaths::new(config::data_dir_from(options));
    let app_updates = app_update::AppUpdateService::new(
        app_update_paths.clone(),
        options
            .app_update_url
            .clone()
            .unwrap_or_else(|| app_update::DEFAULT_RELEASE_BASE.to_string()),
        options.app_update_policy,
        Duration::from_secs(
            options
                .app_update_interval_secs
                .unwrap_or(app_update::DEFAULT_CHECK_INTERVAL_SECS),
        ),
    );
    runtime.set_upgrade_marker(app_update_paths.handoff());
    let reconciled = app_updates.reconcile_startup(now_ms(), &logger);
    logger.info(
        "app_update_reconciled",
        &[
            ("state", reconciled.summary()),
            ("policy", app_updates.policy().to_string()),
            ("handoff", app_update_paths.handoff().display().to_string()),
        ],
    );

    // A silent upgrade closed the tray and nothing else brings it back before the next logon.
    if options.service && matches!(reconciled, app_update::StartupReconcile::Installed { .. }) {
        match session_launch::launch_in_active_session(&tray_image()) {
            Ok(pid) => logger.info("tray_relaunched", &[("pid", pid.to_string())]),
            Err(reason) => logger.info("tray_not_relaunched", &[("reason", reason)]),
        }
    }

    let started = Instant::now();
    let state = Arc::new(
        ServiceState::new(runtime, logger.clone(), config.watch_dirs.clone(), started)
            .with_isolation_marker(isolation_marker.clone()),
    );

    // 3c. Phase 2 telemetry. The ETW consumer and the decoy watchdog share two small,
    //     bounded tables: exact writer PIDs for the directory watcher, and recent process
    //     starts for naming whoever killed a decoy.
    let etw_attributor = Arc::new(etw::FileAttributor::new());
    let recent_processes = Arc::new(etw::RecentProcessTable::new());
    let etw_queue = Arc::new(etw::EtwQueue::default());
    // File objects opened on a canary: the callback uses this small set to let only their
    // `Cleanup`/`Close` records through to the queue (issue #35). Windows only: the Linux build
    // has no ETW session.
    #[cfg(windows)]
    let canary_file_objects = Arc::new(etw::CanaryFileObjects::new());
    let mut etw_processor = EtwProcessor::new(etw_attributor.clone(), recent_processes.clone());

    #[cfg(windows)]
    let mut etw_session = if config.etw {
        match etw::windows_impl::KernelEtwSession::start(
            etw_queue.clone(),
            canary_file_objects.clone(),
        ) {
            Ok(session) => {
                let mut fields = vec![
                    ("session", etw::windows_impl::TRACE_NAME.to_string()),
                    (
                        "providers",
                        format!(
                            "{}, {}",
                            etw::KERNEL_PROCESS_PROVIDER,
                            etw::KERNEL_FILE_PROVIDER
                        ),
                    ),
                    (
                        "file_keywords",
                        format!("0x{:x}", etw::KERNEL_FILE_KEYWORDS),
                    ),
                ];
                // A takeover means a previous consumer was killed without closing its trace
                // (KH-175) and kernel telemetry was missing until this start. It is a `warn`
                // only in the sense that the previous shutdown was not clean, so it rides on
                // the `etw_started` line instead of a second event.
                if session.took_over_stale() {
                    fields.push(("took_over_stale", "true".to_string()));
                }
                logger.info("etw_started", &fields);
                Some(session)
            }
            Err(err) => {
                // Not fatal: the Phase 1 watcher still protects the decoys.
                logger.warn("etw_unavailable", &[("detail", err)]);
                None
            }
        }
    } else {
        logger.info("etw_disabled", &[("reason", "--no-etw".to_string())]);
        None
    };

    // 3d. Phase 3 minifilter bridge. When `blackwall_flt.sys` is loaded it sees the write
    //     before the bytes reach the disk and asks this service for a verdict, so the first
    //     canary modification is refused instead of merely reported afterwards (TDD 6.3).
    //     A missing driver is a normal state: the ETW + WFP + watcher path keeps working.
    let flt_queue = Arc::new(KernelEventQueue::default());
    let flt_counters = Arc::new(PortCounters::default());
    let mut flt_bridge: Option<FltPortHandle> = None;
    if !config.flt {
        logger.info("flt_port_disabled", &[("reason", "--no-flt".to_string())]);
    } else {
        let request =
            PolicyRequest::for_service(std::process::id(), flt_port::DEFAULT_VERDICT_TIMEOUT_MS)
                .with_read_canaries(read_canary_ids.clone());
        match flt_port::start(&request, flt_queue.clone(), flt_counters.clone()) {
            Ok(bridge) => {
                // The ACK bits are the only proof that the kernel layer is active:
                // a driver that predates the thread callback acknowledges the policy
                // without them, and the operator should be able to see that in the log.
                //
                // Issue #10: the VM run said self_protected=false thread_protected=false and
                // `taskkill /F` then killed the service, but the reason (the NTSTATUS from
                // ObRegisterCallbacks) was only visible to a kernel debugger. The driver now
                // puts it in the acknowledgement, and a connection that is missing either
                // layer is logged at warn - an operator reading `info` lines should not have
                // to know which two fields to look for.
                let protected = bridge.self_protected() && bridge.thread_protected();
                let fields = [
                    ("port", flt_port::PORT_NAME.to_string()),
                    ("patterns", request.patterns.join(",")),
                    (
                        "timeout_ms",
                        flt_port::DEFAULT_VERDICT_TIMEOUT_MS.to_string(),
                    ),
                    ("read_canaries", read_canary_ids.len().to_string()),
                    ("mode", "pre_write_block".to_string()),
                    ("self_protected", bridge.self_protected().to_string()),
                    ("thread_protected", bridge.thread_protected().to_string()),
                    ("self_protect_status", bridge.self_protect_status_text()),
                ];
                if protected {
                    logger.info("flt_port_connected", &fields);
                } else {
                    logger.warn("flt_port_connected", &fields);
                }
                flt_bridge = Some(bridge);
            }
            Err(err) => logger.warn(
                "flt_port_unavailable",
                &[
                    ("detail", err.to_string()),
                    ("fallback", "etw+wfp+watcher".to_string()),
                ],
            ),
        }
    }

    // 4a. Decoy watchdogs (`KilledProcessCanary`).
    let watchdog_attributor = build_kill_attributor(&config, recent_processes.clone(), &logger);
    let mut watchdogs = WatchdogSupervisor::new();
    // When a lost decoy is replaced, and when the loop has to stop trying (issue #7).
    let mut decoy_policy = watchdog::RestartPolicy::new();
    // The last health record written, so the 250 ms poll does not rewrite it for nothing.
    let mut decoy_health_cache: Option<blackwall_core::decoy::DecoyHealthFile> = None;
    let mut decoy_spawner: Option<watchdog::PlatformDecoySpawner> = None;
    if !config.watchdog {
        logger.info(
            "watchdog_disabled",
            &[("reason", "--no-watchdog".to_string())],
        );
    } else if !cfg!(windows) {
        logger.warn(
            "watchdog_unavailable",
            &[("detail", "decoy processes are Windows-only".to_string())],
        );
    } else {
        match watchdog::PlatformDecoySpawner::new(&config.watchdog_dir) {
            Ok(spawner) => {
                for id in 1..=config.watchdog_count {
                    if spawn_decoy(&spawner, &mut watchdogs, id, &logger, now_ms()) {
                        decoy_policy.record_restart();
                    }
                }
                publish_decoys(&config, &watchdogs, &logger);
                write_decoy_health(
                    &config,
                    &watchdogs,
                    &decoy_policy,
                    &mut decoy_health_cache,
                    &logger,
                );
                decoy_spawner = Some(spawner);
            }
            Err(err) => logger.warn("watchdog_unavailable", &[("detail", err)]),
        }
    }

    // 4. Watcher.
    #[cfg(windows)]
    let mut watcher = watcher::PlatformFsWatcher::new()
        .with_logger(logger.clone())
        .with_etw_attributor(etw_attributor.clone());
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

    // 5a. The lanes are re-asked every minute (hardening wave 20). Wave 18 asked the kernel
    //     once, at start-up; a service runs for weeks after that, and in that time the name
    //     can be taken, go vacant or stop answering. The audit is the *client's* question
    //     (who answers, and does the answer come) asked from inside, and its record is what
    //     `--doctor` reads days later.
    let lane_audit_path = pipe_audit::path_in(&config::data_dir_from(options));
    let mut lane_audit_cycles = 0u64;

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
            ("intel_rules_state", intel.rules_state().summary()),
            ("intel_memory_only", intel.is_memory_only().to_string()),
            (
                "intel_degraded",
                intel
                    .degraded()
                    .map(|degraded| degraded.summary())
                    .unwrap_or_else(|| "false".to_string()),
            ),
            ("flt_port", flt_bridge.is_some().to_string()),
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
    // What this start-up cost, with every feature already on: the baseline a later number is
    // compared against (issue #17).
    log_memory(&logger, "ready");

    // 6. Detection loop. The pipe thread shares the runtime through `ServiceState`.
    let mut events = Vec::new();
    let mut etw_records = Vec::new();
    let mut stop_reason = "stop_requested";
    let mut last_watchdog_poll = Instant::now();
    let mut last_etw_stats = Instant::now();
    let mut last_exfil_sweep = Instant::now();
    #[cfg(windows)]
    let mut etw_stall = etw::StallWatch::default();
    // Cheap watches: a 200-byte marker file every 2 s, a retention pass every 6 h.
    let mut last_isolation_check = Instant::now();
    let mut last_retention = Instant::now();
    let mut watchdog_kills = 0u64;
    let mut decoy_ends = 0u64;
    let mut recovery_commands = 0u64;
    // Decoy self-heal: a decoy that a legitimate tool removed (Defender quarantine, a sync
    // client rewriting the folder, the user emptying it) is re-created, at a bounded rate and
    // without being scored (KH-078).
    let mut decoy_guard = decoy_guard::DecoyGuard::new();
    let mut last_decoy_heal = Instant::now();
    // The first lane audit waits for the pool to arm its instances (`FIRST_DELAY_S`), the rest
    // run every `INTERVAL_S`.
    let mut last_lane_audit = Instant::now();
    let mut decoy_heals = 0u64;
    let mut etw_canary_writes = 0u64;
    // ETW canary touches whose file was still byte-for-byte the deployed decoy: a recycled
    // FILE_OBJECT address, not a modification (issue #35). Counted, logged, never scored.
    let mut etw_canary_unconfirmed = 0u64;
    let mut etw_attributed = 0u64;
    // A service that runs for weeks must show a flat memory line, and a swapped binary at an
    // allowlisted path must reach the log rather than only the counter (hardening wave 6).
    let mut last_state_caps = Instant::now();
    // The memory line has its own, slower cadence: it is a budget fact, not an event.
    let mut last_memory = Instant::now();
    // Program update: the first check waits a minute so a start-up never blocks on a network
    // timeout; after that the policy's interval decides (a failed check retries sooner).
    let mut next_app_update = Instant::now() + Duration::from_secs(60);
    let mut app_update_quick_retries = 0u32;

    while !stop.load(Ordering::SeqCst) {
        if let Some(max_seconds) = config.max_seconds {
            if started.elapsed().as_secs() >= max_seconds {
                stop_reason = "max_seconds_reached";
                break;
            }
        }

        // Put back any decoy a legitimate tool removed, before the watcher looks at the
        // folder. The write is declared to the watcher first, so the notification it raises is
        // dropped instead of being scored against whichever PID the I/O delta happens to name.
        if config.deploy_canaries && last_decoy_heal.elapsed() >= Duration::from_secs(5) {
            last_decoy_heal = Instant::now();
            let now = now_ms();
            for report in decoy_guard.inspect_all(&decoy_dirs, now) {
                let touched = report.written();
                if !touched.is_empty() {
                    decoy_heals += report.healed.len() as u64;
                    watcher.note_self_write(&touched, now);
                    logger.warn(
                        "decoy_healed",
                        &[
                            ("summary", report.summary()),
                            (
                                "paths",
                                touched
                                    .iter()
                                    .map(|path| path.display().to_string())
                                    .collect::<Vec<_>>()
                                    .join("|"),
                            ),
                        ],
                    );
                }
                if !report.repaired.is_empty() {
                    // A decoy that exists but is read-only cannot produce the write it exists
                    // for, so "it is there" was not the same as "it works" (wave 19).
                    logger.warn(
                        "decoy_repaired",
                        &[
                            ("summary", report.summary()),
                            (
                                "paths",
                                report
                                    .repaired
                                    .iter()
                                    .map(|path| path.display().to_string())
                                    .collect::<Vec<_>>()
                                    .join("|"),
                            ),
                            (
                                "damaged",
                                report
                                    .damaged
                                    .iter()
                                    .map(|(path, problem)| format!("{}:{problem}", path.display()))
                                    .collect::<Vec<_>>()
                                    .join("|"),
                            ),
                        ],
                    );
                }
                if let Some(reason) = report.reason {
                    if reason == "thrashing" {
                        logger.warn(
                            "decoy_thrashing",
                            &[
                                ("summary", report.summary()),
                                (
                                    "remediation",
                                    "something keeps removing the decoys in this folder; the service stops re-creating them so it does not fight it".to_string(),
                                ),
                            ],
                        );
                    }
                }
                for error in &report.errors {
                    logger.warn("decoy_heal_failed", &[("detail", error.clone())]);
                }
            }
        }

        match watcher.poll_events(&mut events) {
            Ok(_) => {}
            Err(err) => logger.warn("poll_failed", &[("detail", err.to_string())]),
        }

        for event in events.drain(..) {
            let now = now_ms();
            if event.action == blackwall_core::traits::FileAction::Modified
                && blackwall_core::canary::is_canary_path(&event.path)
                && canary_guard::is_pristine_decoy(&event.path)
            {
                logger.info(
                    "watcher_canary_write_unconfirmed",
                    &[("path", event.path.display().to_string())],
                );
                continue;
            }
            // Weak evidence is collected for every event (a rename burst and a canary touch),
            // and only the rare burst scores something (hardening wave 8).
            if let Some(verdict) = state.note_file_activity(&event, now) {
                log_verdict(&logger, &verdict);
            }
            let verdict = state.on_file_event(&event, now);
            log_verdict(&logger, &verdict);
        }

        // Minifilter events: the kernel blocked the write and named the writer exactly, so
        // this only has to score the signal and respond (freeze/dump/isolate).
        flt_queue.drain(
            |kernel_event, _queued_at| {
                let now = now_ms();
                let path = PathBuf::from(&kernel_event.path);
                logger.warn(
                    "flt_canary_blocked",
                    &[
                        ("pid", kernel_event.pid.to_string()),
                        ("operation", kernel_event.operation.name().to_string()),
                        ("path", kernel_event.path.clone()),
                        ("decision_id", kernel_event.decision_id.to_string()),
                        ("truncated", kernel_event.path_truncated().to_string()),
                    ],
                );
                // Phase 4 (Tasks 4-2 / 4-4): the driver's phase-4 events carry their own
                // signal. Read-Canary reads and hardlink attempts score ReadCanaryAccess
                // (+100); volume lock/dismount/direct-write tamper scores VolumeTamper (+100).
                match kernel_event.operation {
                    flt_port::FileOperation::ReadCanary | flt_port::FileOperation::HardlinkDeny => {
                        let verdict = state.on_signal(
                            ProcessId(kernel_event.pid),
                            Path::new(""),
                            Signal::ReadCanaryAccess,
                            now,
                        );
                        log_verdict(&logger, &verdict);
                        return;
                    }
                    flt_port::FileOperation::VolumeTamper => {
                        let verdict = state.on_signal(
                            ProcessId(kernel_event.pid),
                            Path::new(""),
                            Signal::VolumeTamper,
                            now,
                        );
                        log_verdict(&logger, &verdict);
                        return;
                    }
                    _ => {}
                }
                let event = FileEvent {
                    path,
                    action: kernel_event.operation.file_action(),
                    at_ms: kernel_event.at_unix_ms,
                    pid: Some(ProcessId(kernel_event.pid)),
                    old_path: None,
                };
                if let Some(verdict) = state.note_file_activity(&event, now) {
                    log_verdict(&logger, &verdict);
                }
                let verdict = state.on_file_event(&event, now);
                log_verdict(&logger, &verdict);
            },
            64,
        );

        // ETW records: exact PIDs for file writes and command lines for recovery tampering.
        etw_records.clear();
        // The whole queue, not a fixed batch: 512 a tick capped the consumer below a burst's
        // arrival rate, so the queue overflowed and dropped its oldest records. Bounded by the
        // queue's capacity; the lock is held for the move only, the work happens after it.
        etw_queue.drain(&mut etw_records, usize::MAX);
        // A batch this large means a burst is arriving faster than a tick drains it: the next
        // drain must not wait out the tick sleep.
        let etw_backlog = etw_records.len() >= 512;
        for record in etw_records.drain(..) {
            let now = etw::now_ms();
            let outcome = etw_processor.on_record(&record, now);
            // Issue #35 double guard: an ETW `CanaryTouched` is only trusted when the decoy
            // on disk really differs from the file BlackWall deployed. A decoy that is still
            // pristine means the address resolved through a stale `FileObject` entry.
            let outcome = match outcome {
                EtwOutcome::CanaryTouched { pid, path, op }
                    if canary_guard::is_pristine_decoy(&path) =>
                {
                    etw_canary_unconfirmed += 1;
                    logger.info(
                        "etw_canary_write_unconfirmed",
                        &[
                            ("pid", pid.to_string()),
                            (
                                "image_path",
                                freezer::process_image(pid)
                                    .map(|image| image.display().to_string())
                                    .unwrap_or_default(),
                            ),
                            ("path", path.display().to_string()),
                            ("operation", op.name().to_string()),
                            ("reason", "decoy_pristine".to_string()),
                        ],
                    );
                    continue;
                }
                other => other,
            };
            match &outcome {
                EtwOutcome::ProcessStarted {
                    recovery: Some(_), ..
                } => recovery_commands += 1,
                EtwOutcome::CanaryTouched { .. } => etw_canary_writes += 1,
                EtwOutcome::Attributed { .. } => etw_attributed += 1,
                _ => {}
            }
            handle_etw_outcome(&logger, &state, &config, outcome, now);
        }
        etw_processor.prune(etw::now_ms());

        // Phase 4 (Task 4-3), Gate 2 sweep: an ExfilSuspect tree that opens an external
        // socket after its 50-file read is caught here. Cheap (an empty suspect list returns
        // at once); throttled so GetExtendedTcpTable is not called on every tick.
        if last_exfil_sweep.elapsed() >= Duration::from_millis(250) {
            last_exfil_sweep = Instant::now();
            for verdict in state.check_exfil_suspects(now_ms()) {
                log_verdict(&logger, &verdict);
            }
        }

        // Observability for the ETW path: a wrong field name or a keyword mismatch shows up
        // as "pushed but never attributed", which is invisible without a counter (KH-027).
        if last_etw_stats.elapsed() >= Duration::from_secs(10) {
            last_etw_stats = Instant::now();
            logger.info(
                "etw_stats",
                &[
                    ("pushed", etw_queue.pushed().to_string()),
                    ("dropped", etw_queue.dropped().to_string()),
                    ("attributed", etw_attributed.to_string()),
                    ("canary_writes", etw_canary_writes.to_string()),
                    ("canary_unconfirmed", etw_canary_unconfirmed.to_string()),
                    (
                        "tracked_objects",
                        etw_processor.tracked_objects().to_string(),
                    ),
                    ("dropped_full", etw_queue.dropped_full().to_string()),
                    ("dropped_locked", etw_queue.dropped_locked().to_string()),
                    ("dropped_kept", etw_queue.dropped_kept().to_string()),
                ],
            );
            #[cfg(windows)]
            if config.etw && etw_stall.tick(etw_queue.pushed(), etw_session.is_some()) {
                // Stop ours first: the name has to be free for the new session.
                etw_session = None;
                match etw::windows_impl::KernelEtwSession::start(
                    etw_queue.clone(),
                    canary_file_objects.clone(),
                ) {
                    Ok(session) => {
                        logger.warn(
                            "etw_restarted",
                            &[("reason", "no_records_or_not_running".to_string())],
                        );
                        etw_session = Some(session);
                    }
                    Err(err) => logger.warn("etw_unavailable", &[("detail", err)]),
                }
            }
        }

        // Decoy watchdog: a decoy that disappeared without being asked to was killed — unless
        // its own exit code says nobody killed it (issue #7).
        if last_watchdog_poll.elapsed() >= Duration::from_millis(watchdog::WATCHDOG_POLL_MS) {
            last_watchdog_poll = Instant::now();
            let now = now_ms();
            if watchdogs.note_healthy(now) > 0 {
                decoy_policy.on_healthy();
                logger.info(
                    "watchdog_recovered",
                    &[("uptime_ms", watchdog::HEALTHY_UPTIME_MS.to_string())],
                );
            }
            let ended = watchdogs.poll(now);
            if !ended.is_empty() {
                watchdog_kills += ended
                    .iter()
                    .filter(|event| event.exit().is_external())
                    .count() as u64;
                decoy_ends += ended
                    .iter()
                    .filter(|event| !event.exit().is_external())
                    .count() as u64;
                handle_watchdog_events(
                    ended,
                    &mut watchdogs,
                    &watchdog_attributor,
                    &WatchdogContext {
                        config: &config,
                        state: &state,
                        logger: &logger,
                        upgrade_marker: Some(app_update_paths.handoff().as_path()),
                    },
                    &mut decoy_policy,
                );
            }
            // Replace what is gone, when the policy's clock allows it: a decoy that keeps
            // ending on its own waits longer each time and the breaker stops the fast loop.
            if let Some(spawner) = decoy_spawner.as_ref() {
                if watchdogs.specs().len() < config.watchdog_count as usize
                    && decoy_policy.is_due(now)
                {
                    let id = watchdogs.next_id();
                    if spawn_decoy(spawner, &mut watchdogs, id, &logger, now) {
                        decoy_policy.record_restart();
                        // The registry is what the simulator, the tray and the VM test read: a
                        // replacement that is not published looks like "no decoy at all" (the
                        // smoke and `run-e2e.ps1` both failed on exactly that before this line).
                        publish_decoys(&config, &watchdogs, &logger);
                    } else {
                        let decision = decoy_policy.on_spawn_failure(now);
                        log_restart_decision(&logger, &decision, &decoy_policy);
                    }
                }
            }
            write_decoy_health(
                &config,
                &watchdogs,
                &decoy_policy,
                &mut decoy_health_cache,
                &logger,
            );
        }

        // Lane audit (hardening wave 20): the same cycle `--ipc-lane-audit` runs once.
        if last_lane_audit.elapsed() >= Duration::from_secs(pipe_audit::FIRST_DELAY_S)
            && (lane_audit_cycles == 0
                || last_lane_audit.elapsed() >= Duration::from_secs(pipe_audit::INTERVAL_S))
        {
            last_lane_audit = Instant::now();
            lane_audit_cycles += 1;
            let (file, notices) = pipe_audit::cycle(
                &lane_audit_path,
                pipe_audit::now_ms(),
                lane_audit_cycles,
                &pipe_audit::real_samples,
            );
            pipe_audit::log_notices(&logger, &notices);
            if lane_audit_cycles == 1 {
                logger.info(
                    "ipc_lane_audit",
                    &[
                        ("record", lane_audit_path.display().to_string()),
                        ("interval_s", pipe_audit::INTERVAL_S.to_string()),
                        ("samples", pipe_audit::SAMPLES.to_string()),
                        (
                            "lanes",
                            file.lanes
                                .iter()
                                .map(|record| format!("{}=", record.lane) + &record.verdict)
                                .collect::<Vec<_>>()
                                .join(","),
                        ),
                    ],
                );
            }
        }

        // Program (MSI) auto-update. `PerPolicy` means: `auto` stages and starts the
        // installer, `notify` only writes the state the tray announces, `off` does nothing.
        // The clock first: `policy()` reads the policy file, and asking it on every tick was
        // twenty file reads a second (most of this loop's CPU on a busy host).
        if Instant::now() >= next_app_update && app_updates.policy().checks() {
            // A failed check (often: no network yet, a minute after boot) is retried after this
            // long instead of leaving "check failed" standing for the whole interval.
            const RETRY_AFTER_FAILED_CHECK: Duration = Duration::from_secs(10 * 60);
            next_app_update = Instant::now() + app_updates.interval();
            let outcome = app_updates.cycle(
                now_ms(),
                app_update::ApplyMode::PerPolicy,
                &app_update::MsiexecLauncher::new(),
                &logger,
            );
            // At most three quick retries in a row: a failure that is not the network (a download
            // that never verifies) must not fetch the installer every ten minutes.
            if matches!(outcome, app_update::CycleOutcome::Failed { .. })
                && app_update_quick_retries < 3
            {
                app_update_quick_retries += 1;
                let retry = RETRY_AFTER_FAILED_CHECK.min(app_updates.interval());
                next_app_update = Instant::now() + retry;
            } else {
                app_update_quick_retries = 0;
            }
            logger.info("app_update_cycle", &[("outcome", outcome.summary())]);
            // The first cycle is the largest single step this service takes in Working Set: it
            // maps the TLS stack (winhttp/secur32/crypt32) that was not loaded before (issue
            // #17, `KH-186`). Saying so here is what lets a memory number be read.
            log_memory(&logger, "app_update");
            if outcome.wants_stop() {
                // The installer is running and will stop this service itself. Starting the
                // supervisor *before* the clean shutdown gives it a process that outlives us
                // and can restart protection if the install never finishes.
                match app_update::spawn_supervisor(app_update_paths.data_dir.as_path()) {
                    Ok(pid) => {
                        logger.info("app_update_supervisor_started", &[("pid", pid.to_string())])
                    }
                    Err(detail) => {
                        logger.warn("app_update_supervisor_failed", &[("detail", detail)])
                    }
                }
                stop_reason = "app_update_install";
                break;
            }
        }

        // Someone may have run `blackwall-svc --unisolate` while we were isolated. The
        // filters are gone but our own state still says "isolated", which would keep the
        // tray red and the user confused; follow the marker instead.
        if last_isolation_check.elapsed() >= Duration::from_secs(2) {
            last_isolation_check = Instant::now();
            state.reconcile_isolation(now_ms());
        }

        // Long-term hygiene while the service runs: a log the user never rotates, a
        // quarantine that fills over months.
        if last_retention.elapsed() >= Duration::from_secs(6 * 60 * 60) {
            last_retention = Instant::now();
            // Interruptible: a `sc stop` that arrives during a year of quarantine must end the
            // pass where it is, not after the last folder (hardening wave 15).
            let report = hygiene::run_interruptible(
                &config,
                log_file.as_deref(),
                None,
                now_ms(),
                &logger,
                &|| stop.load(Ordering::SeqCst),
            );
            if report.removed > 0 {
                logger.info(
                    "retention",
                    &[
                        ("summary", report.summary()),
                        (
                            "quota",
                            hygiene::quota_summary(&config, log_file.as_deref())
                                .describe(&hygiene::policy()),
                        ),
                    ],
                );
            }
        }

        if last_memory.elapsed() >= Duration::from_secs(MEMORY_LOG_INTERVAL_S) {
            last_memory = Instant::now();
            log_memory(&logger, "idle");
        }

        // Bounded state and the allowlist audit, every 30 s (hardening wave 6).
        //
        // The sweep itself is what keeps a month-old service the same size as a fresh one;
        // the log line is what makes that visible. A digest mismatch means someone replaced
        // a program the user cleared — the freeze already happened, this is the explanation.
        if last_state_caps.elapsed() >= Duration::from_secs(30) {
            last_state_caps = Instant::now();
            if let Some(notice) = state.take_allowlist_mismatch() {
                logger.warn(
                    "allowlist_hash_mismatch",
                    &[
                        ("detail", notice.summary()),
                        (
                            "remediation",
                            "the [오탐: 재개] decision was recorded for a different file at this \
                             path, so it is not applied. If the new program is legitimate, decide \
                             again in the tray; otherwise check what replaced it."
                                .to_string(),
                        ),
                    ],
                );
            }
            // Unauthorized edits of `allowlist.json` found on the detection fast path land in
            // the store's queue; a status poll drains it, and so does this sweep when no tray
            // is running to poll (hardening wave 19).
            for event in state.take_allowlist_tamper() {
                logger.warn(
                    "allowlist_external_tamper",
                    &[
                        ("detail", event.summary()),
                        ("at_ms", event.at_ms.to_string()),
                        (
                            "remediation",
                            "this file is written by the service and by `--allowlist-remove` \
                             only; review it with `--doctor` and drop an entry that is not yours \
                             with `blackwall-svc --allowlist-remove`."
                                .to_string(),
                        ),
                    ],
                );
            }
            if let Some(stats) = state.prune_stale(now_ms()) {
                logger.info(
                    "state_caps",
                    &[
                        ("stats", stats.summary()),
                        ("watch_dropped", watcher.dropped_events().to_string()),
                        ("allowlist_entries", allowlist.len().to_string()),
                    ],
                );
            }
            // A clock set backwards stops the ten-second window from ever closing, which is how
            // a program the user resumed gets frozen again and again (wave 21). The scorer
            // re-bases the window and drops what was ahead of the clock; this says so.
            if let Some(rewind) = state.take_clock_rewind() {
                logger.warn(
                    "scorer_clock_rewind",
                    &[
                        ("at_ms", rewind.at_ms.to_string()),
                        ("dropped", rewind.dropped.to_string()),
                        ("rewinds", rewind.rewinds.to_string()),
                        (
                            "detail",
                            "the system clock moved backwards by more than the scoring \
                             window's tolerance, so the events it had recorded are dropped and \
                             the window starts again; a score that was critical before the \
                             jump is not carried across it"
                                .to_string(),
                        ),
                    ],
                );
            }
            // An `allowlist.json` too large to read is moved aside by the write that would
            // otherwise have replaced it (wave 21). The user's decision took effect; this is
            // where the file it could not read is accounted for, once.
            if let Some(preserved) = allowlist.take_oversize_notice() {
                logger.warn(
                    "allowlist_oversize_preserved",
                    &[
                        ("detail", preserved.summary()),
                        (
                            "remediation",
                            "this file is written by the service and by `--allowlist-remove` \
                             only, so a file of this size was not written by either. It was kept \
                             for inspection; the decisions recorded since are in the new file."
                                .to_string(),
                        ),
                    ],
                );
            }
        }

        if !etw_backlog {
            std::thread::sleep(Duration::from_millis(config.tick_ms));
        }
    }

    // 7. Clean shutdown, in the published order (`shutdown::FLUSH_STEPS`, KH-080).
    //
    //    The order is the contract with the SCM: the process may be killed the moment the SCM
    //    loses patience, so what must survive is done first — frozen processes resumed, the
    //    isolation marker cleared, the instance lock released — and what can be re-created
    //    (the pipe, the watcher, the ETW session) last.
    let record_step = |step: &'static str| {
        let recorded = flush
            .lock()
            .map(|mut monitor| monitor.record(step))
            .unwrap_or(false);
        if recorded {
            logger.info("shutdown_step", &[("step", step.to_string())]);
        }
    };
    // 7.0 No new work: the detection loop has already left `while !stop`, so nothing is
    //     watching or polling from here on.
    record_step("stop_new_work");
    if decoy_spawner.is_some() {
        watchdogs.stop_all();
        // Publish an empty registry so tooling never sees a stale decoy PID, and the last
        // health state so the doctor knows why the watchdog last stopped a decoy.
        publish_decoys(&config, &watchdogs, &logger);
        write_decoy_health(
            &config,
            &watchdogs,
            &decoy_policy,
            &mut decoy_health_cache,
            &logger,
        );
    }
    record_step("stop_decoys");
    if let Some(mut bridge) = flt_bridge.take() {
        bridge.stop();
        logger.info("flt_port_closed", &[("stats", bridge.summary())]);
    }
    record_step("close_minifilter_port");
    // Lifts host isolation, clears its marker, and resumes every frozen process. The one step
    // whose loss the user feels immediately.
    let resumed = state.shutdown();
    record_step("lift_isolation_and_resume_frozen");
    // The lock goes before the pipe: an SCM restart or an MSI upgrade that starts the new
    // binary now must not be turned away as a duplicate while this one is still flushing.
    if let Some(guard) = instance_guard {
        drop(guard);
        logger.info(
            "instance_lock_released",
            &[("reason", "shutdown".to_string())],
        );
    }
    record_step("release_instance_lock");
    if let Some(pipe) = pipe {
        pipe.stop();
    }
    record_step("stop_pipe_server");
    watcher.stop();
    record_step("stop_watcher_and_etw");
    let flush_summary = flush
        .lock()
        .map(|monitor| monitor.report())
        .unwrap_or_else(|_| "reason=- steps=0/7 complete=false".to_string());
    logger.info(
        "shutdown",
        &[
            ("reason", stop_reason.to_string()),
            ("flush", flush_summary),
            ("resumed_pids", format!("{resumed:?}")),
            ("uptime_s", started.elapsed().as_secs().to_string()),
            ("ignored_events", state.ignored_events().to_string()),
            ("etw_pushed", etw_queue.pushed().to_string()),
            ("etw_dropped", etw_queue.dropped().to_string()),
            ("etw_canary_writes", etw_canary_writes.to_string()),
            ("etw_canary_unconfirmed", etw_canary_unconfirmed.to_string()),
            ("recovery_disable_commands", recovery_commands.to_string()),
            ("watchdog_kills", watchdog_kills.to_string()),
            ("decoy_ends", decoy_ends.to_string()),
            ("decoy_restarts", decoy_policy.restarts().to_string()),
            ("decoy_heals", decoy_heals.to_string()),
            (
                "flt_events",
                flt_counters.received.load(Ordering::Relaxed).to_string(),
            ),
            (
                "flt_blocked",
                flt_counters.blocked.load(Ordering::Relaxed).to_string(),
            ),
        ],
    );

    #[cfg(windows)]
    if let Some(session) = etw_session.as_mut() {
        session.stop();
    }

    // 7.1 The run is over and it ended on purpose: the ledger is what turns "the service is
    //     not running" into "the service is not running *and the last time it ran it left
    //     this way*". Written last, after the flush above, so a clean marker never claims a
    //     shutdown that did not finish (KH-080).
    crash_ledger.mark_clean(now_ms());
    match crash_ledger.save() {
        Ok(()) => logger.info(
            "crash_state_clean_exit",
            &[("state", crash_ledger.state().describe())],
        ),
        Err(err) => logger.warn(
            "crash_state_unwritable",
            &[
                ("path", crash_state_path.display().to_string()),
                ("detail", err.to_string()),
            ],
        ),
    }

    0
}

/// A decoy watchdog process.
///
/// It holds a small buffer, sleeps, and does nothing else: no files, no network, no child
/// processes. The service stops it on shutdown or replaces it after a kill attempt; it also
/// exits on its own when the service that spawned it disappears, so a force-killed service
/// never leaves a decoy behind holding its executable open.
fn run_decoy(id: u32, parent_pid: u32) -> u8 {
    let buffer = vec![id as u8; 4096];
    loop {
        if parent_pid != 0 && !process_alive(parent_pid) {
            return 0;
        }
        std::hint::black_box(&buffer);
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// `true` while `pid` is a running process.
#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    // SAFETY: a query-only handle, closed immediately; no memory is dereferenced.
    unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(handle) => {
                let _ = CloseHandle(handle);
                true
            }
            Err(_) => false,
        }
    }
}

/// `true` while `pid` exists (Linux tests and console mode).
#[cfg(not(windows))]
fn process_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// Builds the attribution chain for decoy deaths.
///
/// The test-harness report channel is only present when the service was started with
/// `--watchdog-report-dir`; a production service names suspects from ETW `ProcessStart`
/// history alone.
fn build_kill_attributor(
    config: &ServiceConfig,
    recent: Arc<etw::RecentProcessTable>,
    logger: &Arc<Logger>,
) -> watchdog::ChainedAttributor {
    let mut attributors: Vec<Box<dyn watchdog::KillAttributor + Send + Sync>> = Vec::new();
    if let Some(dir) = &config.watchdog_report_dir {
        logger.warn(
            "watchdog_report_channel_enabled",
            &[
                ("directory", dir.display().to_string()),
                (
                    "detail",
                    "test harness only: kill attempts are read from this directory".to_string(),
                ),
            ],
        );
        attributors.push(Box::new(watchdog::ReportDirectoryAttributor::new(
            dir.clone(),
        )));
    }
    attributors.push(Box::new(watchdog::RecentProcessAttributor::new(recent)));
    watchdog::ChainedAttributor::new(attributors)
}

/// Starts one decoy and hands it to the supervisor.
///
/// `true` when a decoy process exists and is now watched; `false` when it could not be started
/// (the caller counts that against the restart policy).
fn spawn_decoy(
    spawner: &watchdog::PlatformDecoySpawner,
    supervisor: &mut WatchdogSupervisor,
    id: u32,
    logger: &Arc<Logger>,
    started_at_ms: u64,
) -> bool {
    let image = spawner
        .dir()
        .join(format!("{}-{id}.exe", watchdog::DECOY_PREFIX));
    match spawner.spawn(id, &image) {
        Ok(handle) => {
            let pid = handle.pid();
            logger.info(
                "watchdog_started",
                &[
                    ("decoy_id", id.to_string()),
                    ("pid", pid.to_string()),
                    ("image", image.display().to_string()),
                ],
            );
            supervisor.adopt(
                watchdog::DecoySpec::new(id, pid, image),
                handle,
                started_at_ms,
            );
            true
        }
        Err(err) => {
            logger.warn(
                "watchdog_spawn_failed",
                &[("decoy_id", id.to_string()), ("detail", err)],
            );
            false
        }
    }
}

/// Writes the watchdog's own state beside the registry (`--doctor` and the VM test read it).
///
/// The file is rewritten when something actually changed, and once per
/// [`watchdog::HEALTH_REFRESH_MS`] so its stamp and countdown stay honest: the poll runs every
/// 250 ms and this must not become its own I/O load.
fn write_decoy_health(
    config: &ServiceConfig,
    supervisor: &WatchdogSupervisor,
    policy: &watchdog::RestartPolicy,
    cache: &mut Option<blackwall_core::decoy::DecoyHealthFile>,
    logger: &Arc<Logger>,
) {
    let now = now_ms();
    let live = supervisor.specs();
    let health = watchdog::health_record(now, config.watchdog_count, &live, policy);
    if let Some(previous) = cache.as_ref() {
        let unchanged = previous.target == health.target
            && previous.decoys == health.decoys
            && previous.consecutive_failures == health.consecutive_failures
            && previous.suspended == health.suspended
            && previous.restarts == health.restarts
            && previous.kills == health.kills
            && previous.ends == health.ends
            && previous.last_exit == health.last_exit;
        let fresh = now.saturating_sub(previous.updated_at_ms) < watchdog::HEALTH_REFRESH_MS;
        if unchanged && fresh {
            return;
        }
    }
    match watchdog::publish_health(&config.watchdog_dir, &health) {
        Ok(()) => *cache = Some(health),
        Err(err) => logger.warn("watchdog_health_failed", &[("detail", err)]),
    }
}

/// Says what the restart policy decided, once per death.
fn log_restart_decision(
    logger: &Arc<Logger>,
    decision: &watchdog::RestartDecision,
    policy: &watchdog::RestartPolicy,
) {
    match decision {
        watchdog::RestartDecision::Now => {}
        watchdog::RestartDecision::At(at_ms) => logger.info(
            "watchdog_restart_deferred",
            &[
                ("next_attempt_at_ms", at_ms.to_string()),
                ("in_ms", at_ms.saturating_sub(now_ms()).to_string()),
                (
                    "consecutive_failures",
                    policy.consecutive_failures().to_string(),
                ),
                (
                    "detail",
                    policy
                        .last_exit()
                        .map(|exit| exit.describe())
                        .unwrap_or_default(),
                ),
            ],
        ),
        watchdog::RestartDecision::Suspended { failures } => logger.warn(
            "watchdog_suspended",
            &[
                ("consecutive_failures", failures.to_string()),
                ("retry_in_ms", watchdog::SUSPENDED_RETRY_MS.to_string()),
                (
                    "detail",
                    policy
                        .last_exit()
                        .map(|exit| exit.describe())
                        .unwrap_or_default(),
                ),
            ],
        ),
    }
}

/// Publishes the live decoy list so the simulator (and a debugging human) can see it.
fn publish_decoys(config: &ServiceConfig, supervisor: &WatchdogSupervisor, logger: &Arc<Logger>) {
    let specs = supervisor.specs();
    match watchdog::publish_registry(&config.watchdog_dir, &specs, now_ms()) {
        Ok(()) => logger.info(
            "watchdog_registry",
            &[
                (
                    "registry",
                    watchdog::registry_path(&config.watchdog_dir)
                        .display()
                        .to_string(),
                ),
                ("decoys", specs.len().to_string()),
                (
                    "pids",
                    specs
                        .iter()
                        .map(|spec| spec.pid.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                ),
            ],
        ),
        Err(err) => logger.warn("watchdog_registry_failed", &[("detail", err)]),
    }
}

/// Everything the watchdog handling needs besides the events themselves.
struct WatchdogContext<'a> {
    config: &'a ServiceConfig,
    state: &'a Service,
    logger: &'a Arc<Logger>,
    /// Upgrade hand-off marker: while it is in force, a dead decoy is the installer's doing.
    upgrade_marker: Option<&'a std::path::Path>,
}

/// Acts on the decoys that are gone.
///
/// Only a death that points at another process is attributed and scored; a decoy that ended on
/// its own is logged with its exit code and counted against the restart policy, and nobody is
/// frozen for it (issue #7).
fn handle_watchdog_events(
    events: Vec<WatchdogEvent>,
    supervisor: &mut WatchdogSupervisor,
    attributor: &watchdog::ChainedAttributor,
    context: &WatchdogContext<'_>,
    policy: &mut watchdog::RestartPolicy,
) {
    let WatchdogContext {
        config,
        state,
        logger,
        upgrade_marker,
    } = *context;
    for event in events {
        let decoy = event.decoy().clone();
        let exit = event.exit().clone();
        let detected_at_ms = match &event {
            WatchdogEvent::Killed { detected_at_ms, .. }
            | WatchdogEvent::Ended { detected_at_ms, .. } => *detected_at_ms,
        };
        let mut fields = vec![
            ("decoy_id", decoy.id.to_string()),
            ("decoy_pid", decoy.pid.to_string()),
            ("image", decoy.image.display().to_string()),
            ("kind", exit.kind().to_string()),
            ("uptime_ms", exit.uptime_ms().to_string()),
            ("detail", exit.describe()),
        ];
        if let Some(code) = exit.code() {
            fields.push(("exit_code", format!("0x{code:08X}")));
        }
        match &event {
            WatchdogEvent::Killed { .. } => logger.warn("watchdog_killed", &fields),
            WatchdogEvent::Ended { .. } => {
                fields.push((
                    "policy",
                    "not attributed: a decoy that ends on its own freezes nothing".to_string(),
                ));
                logger.warn("watchdog_decoy_ended", &fields);
            }
        }

        // An upgrade in flight explains this death: `msiexec` stops the service, the decoys
        // go with it, and a fresh `msiexec.exe` would otherwise be the perfect suspect
        // (KH-023's rule is that a *wrong* guess freezes an innocent program — and here the
        // innocent program is the installer that is replacing BlackWall). The event is still
        // logged above; only the attribution and the response are withheld, and the death is
        // not charged to the restart policy either (it is the installer's doing, not a sign
        // that this host cannot run a decoy).
        if let Some(marker) = upgrade_marker {
            if let Some(handoff) = blackwall_core::upgrade::active_handoff(marker, detected_at_ms) {
                logger.warn(
                    "watchdog_kill_suppressed_upgrade",
                    &[
                        ("decoy_id", decoy.id.to_string()),
                        ("decoy_pid", decoy.pid.to_string()),
                        ("handoff", handoff.describe()),
                    ],
                );
                let decision =
                    policy.on_suppressed_death(decoy.id, decoy.pid, detected_at_ms, exit);
                supervisor.forget(decoy.pid);
                publish_decoys(config, supervisor, logger);
                log_restart_decision(logger, &decision, policy);
                continue;
            }
        }

        if matches!(event, WatchdogEvent::Killed { .. }) {
            match attributor.attribute(&decoy, detected_at_ms) {
                KillAttribution::Unique(pid) => {
                    logger.warn(
                        "watchdog_kill_attributed",
                        &[
                            ("decoy_pid", decoy.pid.to_string()),
                            ("suspect_pid", pid.to_string()),
                        ],
                    );
                    policy.set_last_suspect(pid);
                    // The runtime resolves the image from the process tree; an empty path here
                    // only means "let the OS say which executable this is".
                    let verdict =
                        state.on_watchdog_kill(ProcessId(pid), Path::new(""), detected_at_ms);
                    log_verdict(logger, &verdict);
                }
                KillAttribution::Ambiguous(count) => logger.warn(
                    "watchdog_kill_unattributed",
                    &[
                        ("decoy_pid", decoy.pid.to_string()),
                        ("reason", "ambiguous".to_string()),
                        ("candidates", count.to_string()),
                    ],
                ),
                KillAttribution::Unknown => logger.warn(
                    "watchdog_kill_unattributed",
                    &[
                        ("decoy_pid", decoy.pid.to_string()),
                        ("reason", "no_candidate".to_string()),
                    ],
                ),
            }
        }

        let decision = policy.on_death(decoy.id, decoy.pid, detected_at_ms, exit);
        // The replacement is started from the service loop when the policy's clock allows it.
        supervisor.forget(decoy.pid);
        publish_decoys(config, supervisor, logger);
        log_restart_decision(logger, &decision, policy);
    }
}

/// Acts on one decoded ETW outcome.
fn handle_etw_outcome(
    logger: &Arc<Logger>,
    state: &Service,
    config: &ServiceConfig,
    outcome: EtwOutcome,
    now: u64,
) {
    match outcome {
        EtwOutcome::ProcessStarted {
            pid,
            image,
            command_line,
            recovery,
        } => {
            let image = image
                .filter(|path| !path.as_os_str().is_empty())
                .map(|path| runtime::dos_path(&path))
                .unwrap_or_default();
            // Phase 4 lineage: keyed by (pid, creation time) so a recycled PID is never a
            // parent. `process_identity` reads the parent from Toolhelp and the creation
            // time from GetProcessTimes; when the process is already gone nothing is
            // recorded (the snapshot path in the freezer fills the gap).
            if let Some((parent_pid, created_100ns)) = freezer::process_identity(pid) {
                let image_opt = (!image.as_os_str().is_empty()).then_some(image.as_path());
                state.note_process(pid, parent_pid, created_100ns, image_opt, now);
            }
            let Some(kind) = recovery else {
                if config.scan_process_starts && !image.as_os_str().is_empty() {
                    let verdict = state.on_binary(ProcessId(pid), &image, now);
                    log_intel_verdict(logger, &verdict);
                }
                return;
            };

            logger.warn(
                "recovery_disable_command",
                &[
                    ("pid", pid.to_string()),
                    ("image_path", image.display().to_string()),
                    ("command", kind.name().to_string()),
                    ("command_line", truncate(&command_line, 512)),
                ],
            );
            let verdict = state.on_signal(ProcessId(pid), &image, Signal::RecoveryDisableCmd, now);
            log_verdict(logger, &verdict);
        }
        EtwOutcome::ProcessStopped { pid } => {
            state.note_process_exit(pid);
        }
        EtwOutcome::FileRead { pid, path } => {
            if let Some(verdict) = state.on_read_open(ProcessId(pid), &path, now) {
                log_verdict(logger, &verdict);
            }
        }
        EtwOutcome::CanaryTouched { pid, path, op } => {
            logger.info(
                "etw_canary_write",
                &[
                    ("pid", pid.to_string()),
                    ("path", path.display().to_string()),
                    ("operation", op.name().to_string()),
                    // Issue #35: name the program, not only the PID. Kept after
                    // `operation=` so the CI smoke regex `pid=… path=… operation=…` still reads.
                    (
                        "image_path",
                        freezer::process_image(pid)
                            .map(|image| image.display().to_string())
                            .unwrap_or_default(),
                    ),
                ],
            );
            let action = match op {
                etw::FileOp::Rename => FileAction::Renamed,
                etw::FileOp::Delete => FileAction::Deleted,
                _ => FileAction::Modified,
            };
            let event = FileEvent {
                path,
                action,
                at_ms: now,
                pid: Some(ProcessId(pid)),
                old_path: None,
            };
            if let Some(verdict) = state.note_file_activity(&event, now) {
                log_verdict(logger, &verdict);
            }
            let verdict = state.on_file_event(&event, now);
            log_verdict(logger, &verdict);
        }
        // `Attributed` and `Ignored` are the hot path: a kernel trace delivers thousands of
        // records per second, so they are counted (see the shutdown counters) and never
        // logged per event. Logging them once flooded a 30 s smoke run with 24k lines.
        EtwOutcome::Attributed { pid, path } => {
            // Phase 4 (Task 4-4): write-open records the original magic; a later write that
            // left a random header scores HeaderDestruction.
            if let Some(verdict) = state.on_write_event(ProcessId(pid), &path, now) {
                log_verdict(logger, &verdict);
            }
        }
        EtwOutcome::Ignored(_) => {}
    }
}

/// Shortens a command line for the log without splitting a UTF-8 character.
fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut shortened: String = text.chars().take(max_chars).collect();
    shortened.push('…');
    shortened
}

fn log_intel_verdict(logger: &Arc<Logger>, verdict: &IntelVerdict) {
    match verdict {
        IntelVerdict::Frozen(outcome) => log_detection(logger, outcome),
        IntelVerdict::Clean(answer) => {
            if logger.is_verbose() {
                logger.info(
                    "process_start_clean",
                    &[
                        ("digest", answer.sha256_hex()),
                        ("db_lookups", answer.db_lookups.to_string()),
                    ],
                );
            }
        }
        IntelVerdict::AlreadyFrozen { pid } => {
            logger.info("already_frozen", &[("pid", pid.to_string())]);
        }
        IntelVerdict::Ignored(reason) => {
            if logger.is_verbose() {
                logger.info("intel_ignored", &[("reason", (*reason).to_string())]);
            }
        }
    }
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
            // Issue #17: the TDD's window ends when the suspend returned, so the log says that
            // number on its own instead of leaving it to be guessed from the whole response.
            ("freeze_latency_ms", outcome.freeze_latency_ms.to_string()),
            (
                "detect_to_respond_ms",
                outcome.detect_to_respond_ms.to_string(),
            ),
            ("timings", outcome.response.timings.summary()),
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
    // Set next to complete artifacts only when the timeline could not store the incident.
    if let (Some(_), Some(detail)) = (outcome.artifacts.as_ref(), outcome.artifact_error.as_ref()) {
        logger.error("incident_db_write_failed", &[("detail", detail.clone())]);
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

/// Logs the service's own memory as the three numbers a budget needs.
///
/// The VM reported 20.21 MB of Working Set on 2026-12-14 and 26.95 MB on 2026-12-16 for the
/// same kind of idle service, and a single number at the end of a run could not say whether the
/// product had grown or whether more of the same image was simply resident (issue #17,
/// `KH-186`). So the service says it itself, at the three moments that can move it: `ready`,
/// after a program-update cycle (the first one maps the TLS stack: winhttp/secur32/crypt32),
/// and every five minutes. `ws_mb` is every resident page, `ws_private_mb` is the resident part
/// nobody else owns, and `private_mb` is what was committed.
fn log_memory(logger: &Arc<Logger>, phase: &str) {
    let Some((ws, ws_private, private)) = memory_snapshot() else {
        return;
    };
    logger.info(
        "memory",
        &[
            ("phase", phase.to_string()),
            ("ws_mb", format!("{ws:.2}")),
            ("ws_private_mb", format!("{ws_private:.2}")),
            ("private_mb", format!("{private:.2}")),
        ],
    );
}

/// `(working set MiB, working set private MiB, private bytes MiB)` of this process.
#[cfg(windows)]
fn memory_snapshot() -> Option<(f64, f64, f64)> {
    use windows::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2,
    };
    use windows::Win32::System::Threading::GetCurrentProcess;

    let mut counters = PROCESS_MEMORY_COUNTERS_EX2 {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32,
        ..Default::default()
    };
    // `EX2` extends the `PROCESS_MEMORY_COUNTERS` layout and `cb` tells the API which one it
    // got, so the cast is the documented way to ask for the extended answer.
    let asked = unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX2).cast::<PROCESS_MEMORY_COUNTERS>(),
            counters.cb,
        )
    };
    asked.ok()?;
    let mib = |bytes: usize| (bytes as f64) / (1024.0 * 1024.0);
    Some((
        mib(counters.WorkingSetSize),
        mib(counters.PrivateWorkingSetSize),
        mib(counters.PrivateUsage),
    ))
}

/// Memory sampling needs `psapi`; the Linux tests have no such thing and no budget to keep.
#[cfg(not(windows))]
fn memory_snapshot() -> Option<(f64, f64, f64)> {
    None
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
    fn the_status_reply_fits_at_the_product_own_record_cap_with_normal_paths() {
        // 512 records is `MAX_FROZEN_RECORDS`: the most the runtime will ever put in one
        // snapshot. The measured reply is ~311 KB, a third of the budget, so `frozen_truncated`
        // is a guard for a future cap rather than a state this product can reach today.
        let report = measure_status_frame_load(runtime::MAX_FROZEN_RECORDS, 260);
        assert!(report.is_honest(), "{report:?}");
        assert_eq!(report.dropped, 0, "{report:?}");
        assert_eq!(report.truncated_field, 0);
        assert!(
            report.fitted_bytes < blackwall_core::ipc::MAX_FRAME_BYTES / 2,
            "the normal case is not close to the budget: {report:?}"
        );
    }

    #[test]
    fn even_the_longest_windows_path_at_the_cap_keeps_every_record() {
        // The worst realistic case: 32,767 characters per path (the Windows maximum). 33 MB of
        // raw paths become an 836 KB reply, and **no record is dropped** because wave 18
        // shortens paths before it drops records. This is the boundary the wave was asked to
        // measure: the drop path is not reached from the product's own state.
        let report = measure_status_frame_load(runtime::MAX_FROZEN_RECORDS, 32_767);
        assert!(report.is_honest(), "{report:?}");
        assert_eq!(
            report.dropped, 0,
            "paths were shortened, not dropped: {report:?}"
        );
        assert!(
            report.unfitted_bytes > 10 * report.fitted_bytes,
            "the shortening is what did the work: {report:?}"
        );
        assert!(
            report.fitted_bytes < blackwall_core::ipc::MAX_FRAME_BYTES,
            "still inside the budget: {report:?}"
        );
    }

    #[test]
    fn just_past_the_cap_the_reply_drops_records_counts_them_and_stays_protected() {
        // 4x the cap: this cannot happen today, and the point of measuring it is that the
        // guard is correct when it does — the tray must hear "10 records left out", and the
        // shield must not turn into "not protected" because the list got long.
        let report = measure_status_frame_load(4 * runtime::MAX_FROZEN_RECORDS, 260);
        assert!(report.is_honest(), "{report:?}");
        assert!(report.dropped > 0, "{report:?}");
        assert_eq!(
            report.dropped, report.truncated_field as usize,
            "the count the tray reads is the count that was left out"
        );
        assert!(report.protected, "protection is a fact, not a size");
        assert!(
            report.fitted_bytes
                <= blackwall_core::ipc::FRAME_HEADER_LEN + blackwall_core::ipc::MAX_FRAME_BYTES,
            "{report:?}"
        );
    }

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
            frozen_truncated: 0,
        };
        assert_eq!(
            snapshot.protocol_version,
            blackwall_core::ipc::PROTOCOL_VERSION
        );
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 14: `--allowlist-remove --out`, the answer an elevated child can give
    // -----------------------------------------------------------------------------------

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_main_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    fn allowlist_with_one_entry(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let file = dir.join("allowlist.json");
        let image = dir.join("agent.exe");
        std::fs::write(&image, b"not really a binary").expect("write image");
        let digest = blackwall_core::recover::sha256_hex(&std::fs::read(&image).expect("read"));
        let document = format!(
            r#"{{"version":1,"entries":[{{"image_path":"{}","sha256":"{digest}","added_at_ms":1}}]}}"#,
            image.display().to_string().replace('\\', "\\\\")
        );
        std::fs::write(&file, document).expect("write allowlist");
        (file, image)
    }

    #[test]
    fn allowlist_remove_writes_its_document_to_out_instead_of_stdout() {
        // The tray's `[허용 목록에서 제거]` runs this command through `runas` for a standard
        // user, which hands the parent no pipe. The answer therefore has to be readable from
        // a file — and the file must be the *complete* document, not a partial write.
        let dir = temp_dir("remove_out");
        let (file, image) = allowlist_with_one_entry(&dir);
        let out = dir.join("remove.json");

        let code = allowlist_remove(&image, &file, true, Some(&out));
        assert_eq!(code, 0, "the answer is readable");
        assert!(out.is_file(), "the report must exist at --out");
        let text = std::fs::read_to_string(&out).expect("read out");
        let document: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(document["status"], "removed");
        assert_eq!(document["removed"], true);
        assert_eq!(document["entries"], 0);
        // Atomic: no `.tmp-<pid>` sibling is left behind.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "left behind: {leftovers:?}");
    }

    #[test]
    fn allowlist_remove_reports_a_path_that_was_never_listed() {
        // Removing twice must not fail the second time (a user pressing the button again after
        // an interrupted run), and the document still has to say what happened.
        let dir = temp_dir("remove_twice");
        let (file, image) = allowlist_with_one_entry(&dir);
        let first = dir.join("first.json");
        let second = dir.join("second.json");
        assert_eq!(allowlist_remove(&image, &file, true, Some(&first)), 0);
        assert_eq!(allowlist_remove(&image, &file, true, Some(&second)), 0);
        let document: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&second).expect("read")).expect("json");
        assert_eq!(document["status"], "not_listed");
        assert_eq!(document["removed"], false);
    }

    #[test]
    fn a_damaged_allowlist_is_reported_and_never_rewritten() {
        let dir = temp_dir("remove_damaged");
        let file = dir.join("allowlist.json");
        std::fs::write(&file, b"{ this is not json").expect("write");
        let out = dir.join("damaged.json");

        let code = allowlist_remove(&dir.join("agent.exe"), &file, true, Some(&out));
        assert_eq!(code, EXIT_CONFIG, "a damaged file is exit 2");
        let text = std::fs::read_to_string(&out).expect("the refusal is still documented");
        let document: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(document["status"], "unreadable");
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "{ this is not json",
            "a file that cannot be read is never overwritten"
        );
    }

    #[test]
    fn an_unwritable_out_path_is_a_usage_failure_not_a_silent_success() {
        // The tray reads this file: a run that removed the entry but could not say so would
        // look like a failure and invite a second, confusing attempt.
        let dir = temp_dir("remove_bad_out");
        let (file, image) = allowlist_with_one_entry(&dir);
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a folder").expect("write");
        let code = allowlist_remove(&image, &file, true, Some(&blocker.join("nested.json")));
        assert_eq!(code, crate::recover_cli::EXIT_USAGE);
    }
}
