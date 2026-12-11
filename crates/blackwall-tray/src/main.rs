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
//! (`--status`, `--print-menu`, `--action …`).

mod dashboard;
mod model;
mod options;
mod pipe_client;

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

    match options.command {
        Command::Help => {
            print!("{}", options::USAGE);
            ExitCode::SUCCESS
        }
        Command::PrintMenu => print_menu(),
        Command::PrintDashboard => print_dashboard(),
        Command::Status => print_status(),
        Command::Action(action) => send_action(&action),
        Command::Tray => run_tray(),
    }
}

/// Dumps the context menu model exactly as the tray would build it.
///
/// A menu built from a failed status fetch would say "service unreachable" and silently
/// drop every action row, so a missing snapshot is reported as exit code 3 and the caller
/// (the smoke script, a human, systemd-style retry) can try again.
fn print_menu() -> ExitCode {
    let state = match live_state_checked() {
        Ok(state) => state,
        Err(message) => {
            eprintln!("[tray] {message}");
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };
    let menu = model::build_menu(&state);
    print!("{}", menu.render_text());
    println!("shield={}", state.shield().name());
    println!("connected={}", state.connected);
    ExitCode::SUCCESS
}

/// Dumps the dashboard view model exactly as the window would build it.
fn print_dashboard() -> ExitCode {
    let state = match live_state_checked() {
        Ok(state) => state,
        Err(message) => {
            eprintln!("[tray] {message}");
            return ExitCode::from(EXIT_UNAVAILABLE);
        }
    };
    let view = dashboard::build_view(&state);
    print!("{}", view.render_text());
    ExitCode::SUCCESS
}

/// Prints the service status snapshot as JSON.
fn print_status() -> ExitCode {
    match fetch_status() {
        Ok(status) => match serde_json::to_string_pretty(&status) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("[tray] cannot serialise the status: {err}");
                ExitCode::from(EXIT_UNAVAILABLE)
            }
        },
        Err(message) => {
            eprintln!("[tray] {message}");
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

/// Sends one user decision and reports whether the service executed it.
fn send_action(action: &UserAction) -> ExitCode {
    match send(action) {
        Ok(ActionReply::Confirmed(result)) => {
            println!("action={}", result.action);
            if let Some(pid) = result.pid {
                println!("pid={pid}");
            }
            println!("accepted={}", result.accepted);
            println!("detail={}", result.detail);
            if result.accepted {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(EXIT_REFUSED)
            }
        }
        Ok(ActionReply::Unconfirmed(status)) => {
            // An older service (protocol 1) only ever answers with a status snapshot.
            println!("action={}", action.name());
            println!("accepted=unknown");
            println!("detail=service_replied_with_status_only(protocol 1)");
            println!("frozen_processes={}", status.frozen_processes.len());
            ExitCode::from(EXIT_REFUSED)
        }
        Err(message) => {
            eprintln!("[tray] {message}");
            ExitCode::from(EXIT_UNAVAILABLE)
        }
    }
}

/// Runs the tray on Windows; explains the platform limit elsewhere.
fn run_tray() -> ExitCode {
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

/// Current state, taken from the service when it answers.
///
/// Used by the Win32 tray loop, which must keep showing the last snapshot (with an error
/// line) instead of exiting when the service is momentarily unreachable.
#[cfg(windows)]
fn live_state() -> TrayState {
    let mut state = TrayState::disconnected("service not queried");
    match fetch_status() {
        Ok(status) => state.apply_status(status),
        Err(message) => state.apply_error(message),
    }
    state
}

/// Reads the status snapshot, retrying a few times.
///
/// The service answers one request per connection and re-arms its instance right after
/// (KH-018), so a read-only request can land in the swap window and see the pipe close
/// before the reply. Retrying a read is harmless — unlike a user action, which is never
/// retried automatically.
fn fetch_status() -> Result<blackwall_core::ipc::StatusSnapshot, String> {
    const ATTEMPTS: usize = 3;
    let mut last = "service unreachable".to_string();
    for attempt in 0..ATTEMPTS {
        match with_client(|client| client.status().map_err(|err| err.to_string())) {
            Ok(status) => return Ok(status),
            Err(message) => {
                last = message;
                if attempt + 1 < ATTEMPTS {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                }
            }
        }
    }
    Err(last)
}

/// State for a read-only command; `Err` when the service did not answer.
fn live_state_checked() -> Result<TrayState, String> {
    let mut state = TrayState::disconnected("service not queried");
    let status = fetch_status()?;
    state.apply_status(status);
    Ok(state)
}

fn send(action: &UserAction) -> Result<ActionReply, String> {
    with_client(|client| client.action(action).map_err(|err| err.to_string()))
}

#[cfg(windows)]
fn with_client<T>(
    use_client: impl FnOnce(&mut PipeClient<pipe_client::WindowsPipeTransport>) -> Result<T, String>,
) -> Result<T, String> {
    let transport = pipe_client::WindowsPipeTransport::connect().map_err(|err| err.to_string())?;
    let mut client = PipeClient::new(transport);
    use_client(&mut client)
}

#[cfg(not(windows))]
fn with_client<T>(
    _use_client: impl FnOnce(&mut PipeClient<pipe_client::UnavailableTransport>) -> Result<T, String>,
) -> Result<T, String> {
    Err("the BlackWall service pipe is only reachable on Windows".to_string())
}
