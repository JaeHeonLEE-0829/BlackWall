//! `blackwall-tray` — BlackWall's Session 1 notification-area UI.
//!
//! Idle cost is the whole point (TDD 4.4): the process keeps one Win32 message loop, one
//! `NOTIFYICONDATAW` icon and a handful of `muda` menu items. There is no WebView, no
//! `egui` context and no window until the user opens the menu, so the Working Set stays in
//! the single-digit MB range.
//!
//! ```text
//! ┌─ BlackWall ────────────────┐   icon: green = protected, red = frozen,
//! │ 보호 중 · 동결 0건          │         amber = host isolated / service unreachable
//! │ 최근 동결: 없음             │
//! ├────────────────────────────┤   The menu is rebuilt from the last status snapshot
//! │ [오탐: 재개] sim.exe (PID …) │   whenever it changes; every click becomes one
//! │ [프로세스 종료] sim.exe (…)  │   `UserAction` frame on `\\.\pipe\BlackWallIPC`
//! ├────────────────────────────┤   and the reply (`ActionResult`) is shown on the
//! │ [호스트 전체 격리]          │   status line.
//! ├────────────────────────────┤
//! │ [종료]                     │
//! └────────────────────────────┘
//! ```
//!
//! Everything above the Win32 layer — the shield colour, the labels, the ids, the command
//! mapping and the IPC conversation — lives in [`model`] and [`pipe_client`] and is unit
//! tested on Linux; `tray_win` only pushes strings into menu items.
//!
//! The same binary is also the headless client the Windows CI smoke test uses
//! (`--status`, `--print-menu`, `--print-dashboard`, `--print-recover`, `--print-doctor`,
//! `--print-support-bundle`, `--action …`). Every headless command accepts `--out <PATH>`,
//! which writes the report to
//! a file instead of stdout: a GUI-launched tool has no console to redirect, and a caller
//! that polls for a report should not have to own the child's stdout pipe.

mod alert;
mod close_window;
mod dashboard;
mod elevate;
mod instance;
mod model;
mod notify;
mod options;
mod paths;
mod pipe_client;
mod reconnect;
mod taskbar;

#[cfg(windows)]
mod toast;
#[cfg(windows)]
mod tray_win;

use std::process::ExitCode;

use blackwall_core::ipc::UserAction;
use options::Command;

use crate::model::TrayState;
use crate::pipe_client::{ActionReply, PipeClient};

/// Exit code for a usage error.
const EXIT_USAGE: u8 = 2;
/// Exit code when the service cannot be reached.
const EXIT_UNAVAILABLE: u8 = 3;
/// Exit code when the service refused the decision.
const EXIT_REFUSED: u8 = 4;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let options = match options::parse(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("[tray] {message}");
            eprint!("{}", options::USAGE);
            return ExitCode::from(EXIT_USAGE);
        }
    };

    // Every headless command collects its report here and it is written once, so `--out`
    // and stdout behave identically (and a failure to write is reported like any other).
    let mut report = String::new();
    let code = match &options.command {
        Command::Help => {
            report.push_str(options::USAGE);
            ExitCode::SUCCESS
        }
        Command::PrintMenu => print_menu(&mut report),
        Command::PrintDashboard => print_dashboard(&mut report),
        Command::PrintRecover {
            incident,
            scan,
            on_conflict,
        } => print_recover(&mut report, incident, scan.as_deref(), *on_conflict),
        Command::PrintDoctor => print_doctor(&mut report),
        Command::PrintSupportBundle => print_support_bundle(&mut report),
        Command::ElevationPlan => print_elevation_plan(&mut report),
        Command::DoctorFromOut(path) => print_doctor_from_out(&mut report, path),
        Command::AllowlistRemove(image) => print_allowlist_remove(&mut report, image),
        Command::PrintNotify => print_notify(&mut report),
        Command::PrintAppUpdate => print_app_update(&mut report, None),
        Command::PrintAppUpdateFrom(dir) => print_app_update(&mut report, Some(dir)),
        Command::SetAppUpdatePolicy(policy) => print_set_app_update_policy(&mut report, *policy),
        Command::NotifySelftest => print_notify_selftest(&mut report),
        Command::ReconnectSelftest => print_reconnect_selftest(&mut report),
        Command::TaskbarSelftest => print_taskbar_selftest(&mut report),
        Command::CloseSelftest => print_close_selftest(&mut report),
        Command::InstanceStatus => {
            // Probe and release: the lock is held only for the length of this call.
            let check = instance::acquire();
            report.push_str(&instance::describe(&check));
            ExitCode::SUCCESS
        }
        Command::InstanceHold(millis) => {
            let check = instance::acquire();
            report.push_str(&instance::describe(&check));
            std::thread::sleep(std::time::Duration::from_millis(*millis));
            ExitCode::SUCCESS
        }
        Command::Status => print_status(&mut report, options.pipe),
        Command::StatusLatency { repeat } => {
            print_status_latency(&mut report, *repeat, options.pipe)
        }
        Command::Action(action) => send_action(&mut report, action),
        Command::Tray => return run_tray(),
        Command::Dashboard(tab) => return run_dashboard(*tab),
        Command::Toast => return run_toast(),
    };

    match options.out.as_deref() {
        Some(path) => {
            if let Err(err) = std::fs::write(path, &report) {
                eprintln!("[tray] cannot write {}: {err}", path.display());
                return ExitCode::from(EXIT_UNAVAILABLE);
            }
        }
        None => print!("{report}"),
    }
    if let Some(path) = options.out.as_deref() {
        // Still tell a human where the report went (this line is on stderr on purpose: the
        // file is the report, stdout stays empty).
        eprintln!("[tray] report written to {}", path.display());
    }
    code
}

/// Dumps the context menu model exactly as the tray would build it.
///
/// A menu built from a failed status fetch would say "service unreachable" and silently
/// drop every action row, so a missing snapshot is reported as exit code 3 and the caller
/// (the smoke script, a human, systemd-style retry) can try again.
fn print_menu(report: &mut String) -> ExitCode {
    let state = match live_state_checked() {
        Ok(state) => state,
        Err(message) => {
            eprintln!("[tray] {message}");
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };
    let menu = model::build_menu(&state);
    report.push_str(&menu.render_text());
    report.push_str(&format!("shield={}\n", state.shield().name()));
    report.push_str(&format!("connected={}\n", state.connected));
    ExitCode::SUCCESS
}

/// Dumps the dashboard view model exactly as the window would build it.
///
/// Tab 1 is built from the live snapshot plus the newest incident's `incident.json` (when it
/// can be read), so the banner and the timeline are real. The other two tabs need a child
/// process, so they have their own dumps ([`print_recover`], [`print_doctor`]) and are
/// reported here as not yet loaded.
///
/// When the service cannot be reached the view is still printed — with the shield amber, the
/// reason and the Korean remediation line, exactly as the window shows it while the user is
/// waiting for the service to come back — and the exit code stays `3` so a caller can tell a
/// live snapshot from an offline one.
fn print_dashboard(report: &mut String) -> ExitCode {
    let (state, code) = match live_state_checked() {
        Ok(state) => (state, ExitCode::SUCCESS),
        Err(message) => {
            let mut state = TrayState::disconnected(message.clone());
            state.apply_error(message.clone());
            (state, ExitCode::from(EXIT_UNAVAILABLE))
        }
    };
    let incident = dashboard::incident::for_state(&state);
    let recover = dashboard::RecoverView::new();
    let doctor = dashboard::DoctorView::new();
    let view = dashboard::build_view_with(
        &state,
        &dashboard::DashboardInputs {
            incident: incident.as_ref(),
            doctor: Some(&doctor),
            recover: Some(&recover),
        },
    );
    report.push_str(&view.render_text());
    report.push_str(&format!("connected={}\n", state.connected));
    if let Some(error) = &state.last_error {
        report.push_str(&format!("service_error={}\n", dashboard::one_line(error)));
    }
    report.push_str("recover loaded=false\n");
    report.push_str("doctor loaded=false\n");
    code
}

/// Runs the recovery wizard's dry run and prints its view model (no window).
///
/// This is the same code path the window's `[미리보기 (Dry-Run)]` button takes: the same
/// argument vector, the same parser, the same view model — only the drawing is missing.
fn print_recover(
    report: &mut String,
    incident: &std::path::Path,
    scan: Option<&std::path::Path>,
    on_conflict: blackwall_core::recover::ConflictPolicy,
) -> ExitCode {
    let runner = dashboard::run::ProcessRunner;
    let program = dashboard::run::svc_program();
    let mut wizard = dashboard::RecoverView::new()
        .with_incident(&incident.display().to_string())
        .with_on_conflict(on_conflict);
    if let Some(scan) = scan {
        wizard = wizard.with_scan_dir(&scan.display().to_string());
    }
    let Some(request) = wizard.request(false) else {
        eprintln!("[tray] --print-recover needs an incident directory");
        return ExitCode::from(EXIT_USAGE);
    };
    let view = dashboard::run::run_recover(&runner, &program, &request);
    report.push_str(&view.render_text());
    if view.error.is_some() {
        ExitCode::from(EXIT_UNAVAILABLE)
    } else {
        ExitCode::SUCCESS
    }
}

/// Runs `--doctor --no-repair` and prints its view model (no window).
fn print_doctor(report: &mut String) -> ExitCode {
    let runner = dashboard::run::ProcessRunner;
    let program = dashboard::run::svc_program();
    let view = dashboard::run::run_doctor(&runner, &program, false);
    report.push_str(&view.render_text());
    if view.error.is_some() {
        ExitCode::from(EXIT_UNAVAILABLE)
    } else {
        ExitCode::SUCCESS
    }
}

/// Builds a support bundle and prints the doctor tab exactly as the window shows it after
/// the user presses `[지원 번들 내보내기]` (`--print-support-bundle`).
///
/// The window does two things when that button is pressed: it folds the finished
/// `--support-bundle` run into the tab ([`dashboard::DoctorView::record_bundle`]) and it
/// leaves the folder on screen. This runs the same two child commands in the same order —
/// the tab's own scan first, because the panel the user presses the button on has always been
/// scanned — and prints the same view model and the same `bundle_line`.
///
/// Exit code `0` means a bundle folder exists and the report names it; `3` means the run
/// failed and `bundle_error=` says why (a missing service binary, a full disk, a data folder
/// nobody may read). A failure still prints the view model: the tab is the context of the
/// result, and an empty report would hide which tab it came from.
fn print_support_bundle(report: &mut String) -> ExitCode {
    let runner = dashboard::run::ProcessRunner;
    let program = dashboard::run::svc_program();
    let dir = dashboard::doctor::support_bundle_dir();
    let mut view = dashboard::run::run_doctor(&runner, &program, false);
    let code = match dashboard::run::run_support_bundle(&runner, &program, &dir) {
        Ok(outcome) => {
            view.record_bundle(&outcome.directory, outcome.redacted);
            report.push_str(&view.render_text());
            report.push_str(&format!(
                "bundle directory={} redacted={} exists={}\n",
                outcome.directory,
                outcome.redacted,
                std::path::Path::new(&outcome.directory).is_dir()
            ));
            ExitCode::SUCCESS
        }
        Err(err) => {
            report.push_str(&view.render_text());
            report.push_str(&format!("bundle_error={}\n", dashboard::one_line(&err)));
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    };
    code
}

/// Prints what privilege a rescan and a repair need on **this** machine.
///
/// ```text
/// elevation elevated=false temp=…\BlackWall\temp timeout_secs=180
/// plan repair=false runas=false args=--doctor --no-repair --json out=none
/// plan repair=true runas=true args=--doctor --repair --json --out …\doctor-elevated-…json out=…
/// ```
///
/// The smoke test reads `elevated=` and asserts `runas` follows it: an elevated runner must
/// not ask UAC for rights it already holds, and an unelevated one must. That is the whole
/// decision table of [`dashboard::run::doctor_outcome`], on real hardware, without a UAC
/// prompt (hardening wave 13).
fn print_elevation_plan(report: &mut String) -> ExitCode {
    let elevated = elevate::is_elevated();
    let temp = paths::temp_dir();
    let stamp = elevate::now_ms();
    report.push_str(&format!(
        "elevation elevated={} temp={} timeout_secs={} pid={}\n",
        elevated,
        temp.display(),
        elevate::timeout().as_secs(),
        std::process::id()
    ));
    for repair in [false, true] {
        let launch = elevate::plan(repair, elevated, &temp, stamp, std::process::id());
        report.push_str(&format!(
            "plan repair={} runas={} out={} args={}\n",
            repair,
            launch.needs_elevation(),
            launch
                .out_path()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "none".to_string()),
            launch.args().join(" ")
        ));
    }
    // Hardening wave 14: the same decision table for `[허용 목록에서 제거]`. Printed with a
    // placeholder path: the point is the *decision* (does this machine need UAC?) and the
    // command shape, both of which the smoke test asserts against the runner's real token
    // while a UAC prompt remains impossible to automate (KH-113).
    let sample_image = r"C:\Apps\agent.exe";
    let allowlist =
        elevate::allowlist_plan(elevated, &temp, stamp, std::process::id(), sample_image);
    report.push_str(&format!(
        "plan allowlist_remove runas={} out={} args={}\n",
        allowlist.needs_elevation(),
        elevate::allowlist_out_path(&temp, stamp, std::process::id()).display(),
        allowlist.args().join(" ")
    ));
    ExitCode::SUCCESS
}

/// `--status-latency [--repeat N] [--pipe LANE]`: how long one status round trip takes,
/// measured in-process.
///
/// `--status` answers the same question but pays for a process start, which is most of what a
/// caller would measure. This mode reads the pipe `repeat` times in one process and reports the
/// distribution, so "does a held silent client delay the service?" can be asserted on the IPC
/// path itself instead of on a runner's process spawn time (hardening wave 14).
///
/// Since wave 16 the line also names the lane that answered. A measurement taken while the
/// shared pipe is flooded only means something if it says the reserved control lane answered
/// it — otherwise "the flood missed" and "the lane held" look identical.
fn print_status_latency(
    report: &mut String,
    repeat: u32,
    pipe: pipe_client::PipeChoice,
) -> ExitCode {
    let repeat = repeat.clamp(1, 50);
    let mut readings: Vec<u128> = Vec::new();
    let mut failures = 0u32;
    let mut lanes: Vec<&'static str> = Vec::new();
    let mut servers: Vec<&'static str> = Vec::new();
    let mut identity_notes: Vec<String> = Vec::new();
    let mut last_error: Option<String> = None;
    for _ in 0..repeat {
        let watch = std::time::Instant::now();
        // One attempt per read: a retry would hide exactly the delay this probe looks for.
        let mut lane = "none";
        let mut server = "unverified";
        let mut note: Option<String> = None;
        let result = with_client(pipe, |client| {
            lane = client.lane();
            server = client.server();
            note = client.server_note();
            client.status_with_retry(1).map_err(describe)
        });
        if server == "unverified" && note.is_none() {
            note = Some("the server's process could not be identified".to_string());
        }
        if let Some(note) = note {
            if !identity_notes.iter().any(|seen| seen == &note) {
                identity_notes.push(note);
            }
        }
        let elapsed = watch.elapsed().as_millis();
        if !lanes.contains(&lane) {
            lanes.push(lane);
        }
        if !servers.contains(&server) {
            servers.push(server);
        }
        match result {
            Ok(_) => readings.push(elapsed),
            Err(err) => {
                failures += 1;
                last_error = Some(err);
            }
        }
    }
    report.push_str(&latency_line(&readings, failures, repeat, &lanes, &servers));
    // Why an identity could not be read, when one could not: `server=unverified` on its own
    // says "not checked", and the reason is what decides whether that is expected (a protected
    // process) or a bug in this check.
    for note in &identity_notes {
        report.push_str(&format!("server_identity_error={note}\n"));
    }
    // The reason a read failed is what tells an impostor apart from a busy lane, so it goes
    // into the report (a `--out` reader sees it) and to stderr (a human at a console does).
    // The one-line latency report keeps its shape.
    if let Some(error) = last_error.filter(|_| failures > 0) {
        report.push_str(&format!("status_latency_error={error}\n"));
        eprintln!("[tray] {error}");
    }
    if failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_UNAVAILABLE)
    }
}

/// The one-line report of a latency probe (pure, so its arithmetic is tested).
fn latency_line(
    readings: &[u128],
    failures: u32,
    repeat: u32,
    lanes: &[&'static str],
    servers: &[&'static str],
) -> String {
    let lane = if lanes.is_empty() {
        "none".to_string()
    } else {
        lanes.join(",")
    };
    let server = if servers.is_empty() {
        "unverified".to_string()
    } else {
        servers.join(",")
    };
    if readings.is_empty() {
        return format!(
            "status_latency repeat={repeat} ok=0 failed={failures} no_read_completed lane={lane} server={server}\n"
        );
    }
    let total: u128 = readings.iter().sum();
    let min = readings.iter().copied().min().unwrap_or(0);
    let max = readings.iter().copied().max().unwrap_or(0);
    format!(
        "status_latency repeat={repeat} ok={} failed={failures} min_ms={min} max_ms={max} avg_ms={} lane={lane} server={server}\n",
        readings.len(),
        total / readings.len() as u128
    )
}

/// `--allowlist-remove <IMAGE>`: drop one approval, elevated when the token requires it.
///
/// This is the headless twin of the dashboard's `[허용 목록에서 제거]` button — the same plan,
/// the same command, the same report file — so the Windows smoke test can run the real path on
/// a runner that is already elevated (direct run) and assert the document the tray would read.
fn print_allowlist_remove(report: &mut String, image: &std::path::Path) -> ExitCode {
    let image = image.display().to_string();
    let outcome = dashboard::run::allowlist_outcome(
        &dashboard::run::ProcessRunner,
        &dashboard::run::ShellLauncher,
        &dashboard::run::svc_program(),
        &image,
        elevate::is_elevated(),
        &paths::temp_dir(),
        elevate::now_ms(),
    );
    report.push_str(&format!("allowlist_remove outcome={:?}\n", outcome));
    report.push_str(&format!("{}\n", outcome.message(&image)));
    if outcome.removed() {
        ExitCode::SUCCESS
    } else if outcome.is_failure() {
        ExitCode::from(EXIT_UNAVAILABLE)
    } else {
        // Declined, not listed, already gone: nothing changed and nothing is broken.
        ExitCode::from(EXIT_REFUSED)
    }
}

/// Prints the view model of a doctor document an elevated run left on disk.
fn print_doctor_from_out(report: &mut String, path: &std::path::Path) -> ExitCode {
    let view = dashboard::run::run_doctor_from_out(path);
    report.push_str(&view.render_text());
    if view.error.is_some() {
        ExitCode::from(EXIT_UNAVAILABLE)
    } else {
        ExitCode::SUCCESS
    }
}

/// Prints the balloon notifications this moment would raise (no window, no balloon).
///
/// A freshly created [`notify::NotificationCenter`] has no memory, so what it prints is
/// exactly "if the tray had just started and saw this state, this is what it would say".
/// The live tray keeps one center for its lifetime, which is what stops the repeat.
fn print_notify(report: &mut String) -> ExitCode {
    let state = match live_state_checked() {
        Ok(state) => state,
        Err(message) => {
            // No service answer means no state change to announce — the amber shield is the
            // signal, and this command says the same thing in words.
            report.push_str(&format!(
                "notify unavailable: {}\n",
                dashboard::one_line(&message)
            ));
            report.push_str("note none\n");
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };
    let mut center = notify::NotificationCenter::default();
    let sink = notify::NullSink;
    let delivered = center.poll(&state, std::time::Instant::now(), &sink);
    report.push_str(&notify::describe_history(&center));
    report.push_str(&format!(
        "notify observed={} delivered={} cooldown_secs={}\n",
        center.history().len(),
        delivered,
        center.cooldown().as_secs()
    ));
    ExitCode::SUCCESS
}

/// Prints the scripted notification sequence with its rate-limiting decisions.
///
/// Deterministic on purpose (fixed timestamps, a recording sink): the Windows smoke test
/// asserts that a repeated poll never repeats a balloon and that a doctor failure is
/// announced once. Nothing here touches the service or the shell.
fn print_notify_selftest(report: &mut String) -> ExitCode {
    let lines = notify::selftest_lines();
    for line in &lines {
        report.push_str(line);
        report.push('\n');
    }
    // The count is balloons, not lines: the dump also carries one `route …` line per balloon
    // (which tab a click opens), and a caller counting lines would read the routes as notes.
    let notes = lines
        .iter()
        .filter(|line| line.starts_with("note kind="))
        .count();
    let routes = lines
        .iter()
        .filter(|line| line.starts_with("route kind="))
        .count();
    report.push_str(&format!("notify selftest notes={notes} routes={routes}\n"));
    ExitCode::SUCCESS
}

/// Prints the scripted reconnection sequence (`--reconnect-selftest`).
///
/// Text instead of a claim: the Windows smoke test cannot restart a service inside one job
/// and watch a real tray recover, so the state machine is exercised on a fixed script and
/// the output is asserted (`restored outage_ms=…`, `outages=2`).
fn print_reconnect_selftest(report: &mut String) -> ExitCode {
    for line in reconnect::selftest_lines() {
        report.push_str(&line);
        report.push('\n');
    }
    ExitCode::SUCCESS
}

/// Prints the scripted shell-restart recovery sequence (`--taskbar-selftest`).
///
/// Text instead of a claim: `explorer.exe` cannot be restarted inside the CI job, so the
/// decision table behind the tray's `TaskbarCreated` handling is exercised on a fixed script
/// and the output is asserted (`restart n=2 action=deferred`, `heal n=2 action=skipped`,
/// `storm=true`).
fn print_taskbar_selftest(report: &mut String) -> ExitCode {
    for line in taskbar::selftest_lines() {
        report.push_str(&line);
        report.push('\n');
    }
    ExitCode::SUCCESS
}

/// Prints the proof that an installer's `WM_CLOSE` reaches the tray loop (`--close-selftest`).
///
/// The MSI cannot be installed inside the CI job, so the smoke test asserts this instead: the
/// window exists, the close message is dispatched to it, and the loop's flag is set. A
/// `handled=false` here means every upgrade still waits its ten seconds and then has the tray
/// killed (hardening wave 11).
fn print_close_selftest(report: &mut String) -> ExitCode {
    let mut handled = false;
    for line in close_window::selftest_lines() {
        if line.starts_with("close_window posted=true handled=true") {
            handled = true;
        }
        report.push_str(&line);
        report.push('\n');
    }
    if handled {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_USAGE)
    }
}

/// Prints the service status snapshot as JSON.
fn print_status(report: &mut String, pipe: pipe_client::PipeChoice) -> ExitCode {
    match fetch_status_via(pipe) {
        Ok(status) => match serde_json::to_string_pretty(&status) {
            Ok(json) => {
                report.push_str(&json);
                report.push('\n');
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("[tray] cannot serialise the status: {err}");
                ExitCode::from(EXIT_UNAVAILABLE)
            }
        },
        Err(message) => {
            // The reason goes into the report as well as stderr (hardening wave 17): a script
            // reads `--out`, and "the pipe is served by somebody else" is the one answer that
            // must not be lost in a console nobody kept. A green-looking status is exactly what
            // an impostor pipe tries to produce, so the report has to be able to say it failed.
            report.push_str(&format!("status_error={message}\n"));
            eprintln!("[tray] {message}");
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

/// Sends one user decision and reports whether the service executed it.
fn send_action(report: &mut String, action: &UserAction) -> ExitCode {
    match send(action) {
        Ok(ActionReply::Confirmed(result)) => {
            report.push_str(&format!("action={}\n", result.action));
            if let Some(pid) = result.pid {
                report.push_str(&format!("pid={pid}\n"));
            }
            report.push_str(&format!("accepted={}\n", result.accepted));
            report.push_str(&format!("detail={}\n", result.detail));
            if result.accepted {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(EXIT_REFUSED)
            }
        }
        Ok(ActionReply::Unconfirmed(status)) => {
            // An older service (protocol 1) only ever answers with a status snapshot.
            report.push_str(&format!("action={}\n", action.name()));
            report.push_str("accepted=unknown\n");
            report.push_str("detail=service_replied_with_status_only(protocol 1)\n");
            report.push_str(&format!(
                "frozen_processes={}\n",
                status.frozen_processes.len()
            ));
            ExitCode::from(EXIT_REFUSED)
        }
        Err(message) => {
            // The elevated child of a standard-user control action (issue #36) has no console:
            // its `--out` file is the only report the parent reads back, so the transport error
            // goes there as well as to stderr.
            report.push_str(&format!(
                "action={}\naccepted=unknown\ndetail={}\n",
                action.name(),
                message.replace(['\r', '\n'], " ")
            ));
            eprintln!("[tray] {message}");
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

/// Lets go of the console window Windows opened for this process.
///
/// The tray is a console program (its headless commands print), so a start from the logon
/// `Run` key or the Start menu gets a console window of its own that stays on the desktop,
/// and closing it kills the tray. A console shared with a shell (more than one process
/// attached) is somebody else's and is left alone.
// shortcut: the window still flashes once at start; a windows-subsystem launcher would
// remove that, worth it if users report the flash.
#[cfg(windows)]
fn release_own_console() {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
        fn FreeConsole() -> i32;
    }
    let mut attached = [0u32; 2];
    // SAFETY: the buffer holds the two entries its length says; both calls take no pointers
    // beyond it.
    unsafe {
        if GetConsoleProcessList(attached.as_mut_ptr(), attached.len() as u32) == 1 {
            FreeConsole();
        }
    }
}

/// Runs the tray on Windows; explains the platform limit elsewhere.
///
/// The single-instance guard runs before the message loop: a second launch hands over to the
/// icon that is already in the notification area and exits successfully, which is what a
/// double-click deserves. A stale lock from a crashed tray is reclaimed instead of blocking
/// the start (`blackwall_core::singleton`).
fn run_tray() -> ExitCode {
    let check = instance::acquire();
    match &check {
        blackwall_core::singleton::InstanceCheck::Duplicate { holder, .. } => {
            eprintln!(
                "[tray] another BlackWall tray (pid {}) already runs in this session; nothing to do",
                holder.pid
            );
            return ExitCode::SUCCESS;
        }
        blackwall_core::singleton::InstanceCheck::Unavailable { reason } => {
            eprintln!("[tray] single-instance guard unavailable: {reason}");
        }
        _ => {}
    }
    // Hold the guard for the whole lifetime of the icon.
    let _guard = check.guard();

    #[cfg(windows)]
    release_own_console();

    #[cfg(windows)]
    {
        tray_win::run()
    }

    #[cfg(not(windows))]
    {
        eprintln!(
            "[tray] the notification-area icon is Windows-only; use --status / --print-menu / --action here"
        );
        ExitCode::from(EXIT_USAGE)
    }
}

/// Runs the dashboard window in this process and exits when it closes (`--dashboard`).
///
/// The tray starts this as a child so the OpenGL driver's memory dies with the window (#27).
/// It takes no single-instance lock: that lock means "an icon exists", and holding it here
/// would stop the tray from starting while a dashboard is open.
fn run_dashboard(tab: dashboard::Tab) -> ExitCode {
    #[cfg(windows)]
    release_own_console();
    match dashboard::open_on(live_state(), tab) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("[tray] dashboard: {err}");
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

/// Shows the pending alert as a toast and exits when it is gone (`--toast`, the tray's child).
fn run_toast() -> ExitCode {
    #[cfg(windows)]
    {
        release_own_console();
        if let Err(err) = toast::run() {
            eprintln!("[tray] toast: {err}");
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
        ExitCode::SUCCESS
    }
    #[cfg(not(windows))]
    {
        eprintln!("[tray] the toast is Windows-only");
        ExitCode::from(EXIT_UNAVAILABLE)
    }
}

/// Current state, taken from the service when it answers.
///
/// Used by the Win32 tray loop and the dashboard child, which must keep showing the last
/// snapshot (with an error line) instead of exiting when the service is momentarily
/// unreachable.
fn live_state() -> TrayState {
    let mut state = TrayState::disconnected("service not queried");
    match fetch_status() {
        Ok(status) => state.apply_status(status),
        Err(message) => state.apply_error(message),
    }
    state.with_app_update(read_app_update())
}

/// The program-update state the service wrote (`%ProgramData%\BlackWall\app_update.json`).
///
/// One small read per poll. It cannot come from the IPC status reply: the interesting moments
/// (an announced release, an upgrade that just failed) are exactly the ones where the service
/// is not answering.
fn read_app_update() -> Option<blackwall_core::upgrade::AppUpdateState> {
    read_app_update_from(&paths::service_data_root())
}

/// [`read_app_update`] for an explicit data directory (the smoke test's sandbox).
fn read_app_update_from(root: &std::path::Path) -> Option<blackwall_core::upgrade::AppUpdateState> {
    let path = root.join(blackwall_core::upgrade::STATE_FILE);
    blackwall_core::upgrade::AppUpdateState::read(&path)
}

/// Runs `blackwall-svc <args>` through UAC (`ShellExecuteExW runas`) and waits.
///
/// The tray is never elevated itself; the one-shot child is, and only for the length of one
/// command. Shared by the policy change and the "install the new version" menu row.
fn run_elevated_svc(args: Vec<String>) -> Result<elevate::ElevationOutcome, String> {
    let svc = std::env::current_exe()
        .map_err(|error| format!("cannot find this executable: {error}"))?
        .parent()
        .map(|dir| dir.join("blackwall-svc.exe"))
        .ok_or_else(|| "cannot locate blackwall-svc.exe".to_string())?;
    Ok(elevate::run_elevated(&svc, &args, elevate::timeout()))
}

/// The tray menu's "[새 버전 … 설치]" row: verify, stage and install, elevated.
///
/// Returns the sentence the tray shows as its last result. The decisions that matter are not
/// made here — the service's policy file, the signed manifest and the verifier decide — this
/// only carries the user's answer to them.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn app_update_install(version: Option<&str>) -> String {
    // The dashboard's one-click update button sends the same two switches
    // (`dashboard::update::UPDATE_ARGS`).
    let args = dashboard::update::UPDATE_ARGS
        .iter()
        .map(|arg| (*arg).to_string())
        .collect();
    match run_elevated_svc(args) {
        Ok(outcome) => {
            // The proof is not the exit code (the child installs and exits), it is what the
            // service wrote down: a hand-off in force or a recorded failure.
            let state = read_app_update();
            match state {
                Some(state)
                    if matches!(
                        state.phase,
                        blackwall_core::upgrade::AppUpdatePhase::Applying
                    ) =>
                {
                    format!(
                        "update: {} 설치를 시작했습니다 ({})",
                        state
                            .available
                            .as_ref()
                            .map(|release| release.version.clone())
                            .or_else(|| version.map(str::to_string))
                            .unwrap_or_else(|| "새 버전".to_string()),
                        match &outcome {
                            elevate::ElevationOutcome::Finished { .. } => "권한 상승 완료",
                            elevate::ElevationOutcome::TimedOut { .. } =>
                                "권한 상승 대기 시간 초과",
                            elevate::ElevationOutcome::Declined => "권한 상승 취소",
                            elevate::ElevationOutcome::Failed(_) => "권한 상승 실패",
                        }
                    )
                }
                Some(state) => format!("update: {}", state.headline_ko()),
                None => "update: 서비스 상태를 읽지 못했습니다".to_string(),
            }
        }
        Err(detail) => format!("update: {detail}"),
    }
}

/// `--print-app-update`: the state, the policy, and whether a balloon is due.
fn print_app_update(report: &mut String, data_dir: Option<&std::path::Path>) -> ExitCode {
    let root = match data_dir {
        Some(dir) => dir.to_path_buf(),
        None => paths::service_data_root(),
    };
    let policy_file = root.join(blackwall_core::upgrade::POLICY_FILE);
    let loaded = blackwall_core::upgrade::load_policy(&policy_file);
    let state = read_app_update_from(&root);
    report.push_str(&format!(
        "app_update data_dir={} policy={} policy_problem={}\n",
        root.display(),
        loaded.policy,
        loaded.problem.as_deref().unwrap_or("-")
    ));
    let Some(state) = state else {
        report.push_str("app_update state=missing note none\n");
        return ExitCode::SUCCESS;
    };
    report.push_str(&format!(
        "app_update phase={} current={} latest={} driver_changed={} detail={}\n",
        state.phase.name(),
        state.current_version,
        state
            .available
            .as_ref()
            .map(|release| release.version.as_str())
            .unwrap_or("-"),
        state
            .available
            .as_ref()
            .map(|release| release.driver_changed.to_string())
            .unwrap_or_else(|| "-".to_string()),
        state.detail.as_deref().unwrap_or("-")
    ));
    report.push_str(&format!("app_update headline={}\n", state.headline_ko()));
    // The balloon decision, without a notification area: the same `wants_notification` the
    // live tray uses, observed on a fresh center so this command is deterministic.
    let tray = TrayState::disconnected("print").with_app_update(Some(state));
    let mut center = notify::NotificationCenter::default();
    let delivered = center.poll(&tray, std::time::Instant::now(), &notify::NullSink);
    report.push_str(&notify::describe_history(&center));
    report.push_str(&format!(
        "app_update label={} balloons={delivered}\n",
        tray.update_label_ko().unwrap_or_else(|| "-".to_string())
    ));
    ExitCode::SUCCESS
}

/// `--app-update-policy`: writes the policy through the elevated one-shot.
///
/// The tray is an ordinary user process and the policy file lives inside the installer's ACL,
/// so this is a UAC prompt by design (`elevate::run_elevated`, like the allowlist removal).
fn print_set_app_update_policy(
    report: &mut String,
    policy: blackwall_core::upgrade::AppUpdatePolicy,
) -> ExitCode {
    let outcome = match run_elevated_svc(vec![
        "--app-update-policy".to_string(),
        policy.name().to_string(),
    ]) {
        Ok(outcome) => outcome,
        Err(detail) => {
            report.push_str(&format!("app_update policy=failed detail={detail}\n"));
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };
    let path = paths::service_data_root().join(blackwall_core::upgrade::POLICY_FILE);
    let loaded = blackwall_core::upgrade::load_policy(&path);
    let applied = loaded.policy == policy;
    let elevation = match &outcome {
        elevate::ElevationOutcome::Finished { exit_code, .. } => {
            format!("finished exit={exit_code}")
        }
        elevate::ElevationOutcome::Declined => "declined".to_string(),
        elevate::ElevationOutcome::TimedOut { .. } => "timed_out".to_string(),
        elevate::ElevationOutcome::Failed(detail) => format!("failed detail={detail}"),
    };
    report.push_str(&format!(
        "app_update policy={} wanted={} applied={} elevation={elevation}\n",
        loaded.policy, policy, applied
    ));
    if applied {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_REFUSED)
    }
}

/// Reads the status snapshot, retrying a few times.
///
/// The service answers one request per connection and re-arms its instance right after
/// (KH-018), so a read-only request can land in the swap window and see the pipe close
/// before the reply. Retrying a read is harmless — unlike a user action, which is never
/// retried automatically.
fn fetch_status() -> Result<blackwall_core::ipc::StatusSnapshot, String> {
    fetch_status_via(pipe_client::PipeChoice::Auto)
}

/// Reads the status snapshot through the lanes `pipe` names, retrying a few times.
fn fetch_status_via(
    pipe: pipe_client::PipeChoice,
) -> Result<blackwall_core::ipc::StatusSnapshot, String> {
    const ATTEMPTS: usize = 3;
    let mut last = "service unreachable".to_string();
    for attempt in 0..ATTEMPTS {
        match with_client(pipe, |client| client.status_with_retry(1).map_err(describe)) {
            Ok(status) => return Ok(status),
            Err(message) => {
                last = message;
                // An access-denied answer will not change by asking again.
                if last.contains("access denied") {
                    break;
                }
                if attempt + 1 < ATTEMPTS {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                }
            }
        }
    }
    Err(last)
}

/// One transport error as the status line shows it: the reason **and** what to do about it.
fn describe(error: pipe_client::TransportError) -> String {
    format!("{error} — {}", error.remediation())
}

/// State for a read-only command; `Err` when the service did not answer.
fn live_state_checked() -> Result<TrayState, String> {
    let mut state = TrayState::disconnected("service not queried");
    let status = fetch_status()?;
    state.apply_status(status);
    Ok(state.with_app_update(read_app_update()))
}

fn send(action: &UserAction) -> Result<ActionReply, String> {
    with_client(pipe_client::PipeChoice::Auto, |client| {
        client.action(action).map_err(describe)
    })
}

#[cfg(windows)]
fn with_client<T>(
    pipe: pipe_client::PipeChoice,
    use_client: impl FnOnce(&mut PipeClient<pipe_client::WindowsPipeTransport>) -> Result<T, String>,
) -> Result<T, String> {
    let transport =
        pipe_client::WindowsPipeTransport::connect_via(pipe).map_err(|err| err.to_string())?;
    let mut client = PipeClient::new(transport);
    use_client(&mut client)
}

#[cfg(not(windows))]
fn with_client<T>(
    _pipe: pipe_client::PipeChoice,
    _use_client: impl FnOnce(&mut PipeClient<pipe_client::UnavailableTransport>) -> Result<T, String>,
) -> Result<T, String> {
    Err("the BlackWall service pipe is only reachable on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_latency_probe_reports_min_max_and_average() {
        let line_with_readings = latency_line(&[3, 9, 6], 0, 3, &["control"], &["installed"]);
        assert!(
            line_with_readings.contains("repeat=3 ok=3 failed=0 min_ms=3 max_ms=9 avg_ms=6"),
            "{line_with_readings}"
        );
        assert!(
            line_with_readings.contains("lane=control"),
            "the line says which lane answered: {line_with_readings}"
        );
        assert!(
            line_with_readings.contains("server=installed"),
            "the line says who answered it: {line_with_readings}"
        );
        assert!(line_with_readings.ends_with('\n'));

        // A probe that never got an answer must say so instead of printing zeroes.
        let empty = latency_line(&[], 5, 5, &[], &[]);
        assert!(empty.contains("ok=0 failed=5 no_read_completed"), "{empty}");
        assert!(empty.contains("repeat=5"), "{empty}");
        assert!(empty.contains("lane=none"), "{empty}");
    }

    #[test]
    fn a_latency_probe_names_every_lane_it_used() {
        // `--pipe auto` falls back to the shared lane when the control lane is missing (an
        // older service), so the report must be able to say both lanes answered — a single
        // lane name would hide the fallback.
        let mixed = latency_line(&[1, 2], 0, 2, &["control", "main"], &["installed"]);
        assert!(mixed.contains("lane=control,main"), "{mixed}");
    }

    #[test]
    fn a_latency_probe_never_claims_zero_when_it_measured_nothing() {
        // `min()`/`max()` on an empty slice are `None`; the guard above is what keeps the report
        // from showing `max_ms=0`, which would read as "instant" (KH-052: a number on screen is
        // a measurement, not a default).
        let line_without_readings = latency_line(&[], 2, 2, &["none"], &["unverified"]);
        assert!(
            !line_without_readings.contains("max_ms"),
            "{line_without_readings}"
        );
    }
}
