//! Windows notification-area window: one Win32 message loop, one `tray-icon`, `muda` menu.
//!
//! Why the loop looks like this:
//!
//! * `tray-icon` creates its own hidden window and handles right-click by running
//!   `TrackPopupMenu` inside its window procedure, so the thread must dispatch messages
//!   (`PeekMessage` + `DispatchMessageW`). `GetMessageW` would block and stop the polling
//!   that keeps the shield colour current, so the loop pumps with `PeekMessage` and
//!   sleeps 50 ms — that is ~0 % CPU at idle and still feels instant to a click.
//! * One connection per request: the service creates its pipe instances in blocking mode
//!   and disconnects a client after a single request/reply exchange.
//! * The menu items are created once and only their text/enabled flag changes. `muda`
//!   fixes ids at creation, which is why [`crate::model::command_for`] reads the PID from
//!   the current state for the stable `resume` / `terminate` rows.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use tray_icon::menu::{IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
};

use crate::dashboard::Tab;
use crate::model::{self, Command, MenuItemModel, MenuModel, ShieldColor, TrayState, ICON_SIZE};
use crate::notify::{self, NotificationCenter};
#[cfg(test)]
use crate::pipe_client::ActionReply;
use crate::reconnect::{ReconnectTracker, Transition};

/// How often the tray asks the service for a fresh snapshot.
const POLL_INTERVAL: Duration = Duration::from_millis(2_000);
/// How long one message-loop iteration sleeps before pumping again.
const PUMP_SLEEP: Duration = Duration::from_millis(50);

/// The menu items the tray keeps alive for the whole session.
struct Rows {
    status: MenuItem,
    recent: MenuItem,
    dashboard: MenuItem,
    resume: MenuItem,
    terminate: MenuItem,
    host: MenuItem,
    quit: MenuItem,
}

impl Rows {
    /// Creates every row with a placeholder label; [`apply_model`] fills in the text.
    fn new() -> Self {
        Self {
            status: MenuItem::with_id(model::ID_STATUS, "보호 상태 확인 중", false, None),
            recent: MenuItem::with_id(model::ID_RECENT_ALERT, "최근 동결: 없음", false, None),
            dashboard: MenuItem::with_id(model::ID_OPEN_DASHBOARD, "[보호 상태 열기]", true, None),
            resume: MenuItem::with_id(model::ID_RESUME, "[오탐: 재개]", false, None),
            terminate: MenuItem::with_id(model::ID_TERMINATE, "[프로세스 종료]", false, None),
            host: MenuItem::with_id(model::ID_HOST_TOGGLE, "[호스트 전체 격리]", false, None),
            quit: MenuItem::with_id(model::ID_QUIT, "[종료]", true, None),
        }
    }
}

/// Runs the notification-area UI until the user picks `[종료]`.
pub fn run() -> ExitCode {
    let rows = Rows::new();
    let mut state = crate::live_state();
    let mut last_model = model::build_menu(&state);
    apply_model(&rows, &last_model);

    let tray = match create_tray(&state, &rows) {
        Ok(tray) => tray,
        Err(err) => {
            eprintln!("[tray] cannot create the notification-area icon: {err}");
            return ExitCode::from(3);
        }
    };

    let mut last_poll = Instant::now();
    let mut last_result: Option<String> = None;
    // The window the installer closes. `util:CloseApplication` asks every top-level window this
    // process owns to close; tray-icon's own hidden window does not answer `WM_CLOSE`, so
    // without this one the installer waits its full timeout and then kills the tray (leaving a
    // ghost icon behind). See `crate::close_window` (hardening wave 11).
    let close_window = match crate::close_window::CloseWindow::create() {
        Ok(window) => Some(window),
        Err(err) => {
            // Not fatal: the icon works, only an upgrade becomes the old slow way again.
            eprintln!("[tray] close_window_unavailable detail={err}");
            None
        }
    };
    // One center for the whole session: its memory is what keeps a 2-second poll from
    // turning one freeze into a balloon every two seconds.
    let mut center = NotificationCenter::default();
    // A restarted service is a new session; this is what tells the tray so.
    let mut tracker = ReconnectTracker::new();
    let sink = notify::ToastSink;
    // The dashboard window lives in a child process (#27); this is the one that is open.
    let mut dashboard_child: Option<std::process::Child> = None;
    // A control action sent off the UI thread (issue #36): a standard-user tray asks the shell
    // for an elevated `blackwall-tray --action … --out <file>` child, which means a UAC prompt
    // and a wait. The loop keeps pumping messages while the worker thread waits; the answer is
    // folded into the status row when it arrives.
    let mut action_pending: Option<(
        std::sync::mpsc::Receiver<crate::elevate::ActionOutcome>,
        String,
    )> = None;

    loop {
        // 0. Did anything ask this process to exit? `util:CloseApplication` during an MSI
        //    upgrade or uninstall sends `WM_CLOSE` to our top-level windows, and the end of a
        //    session sends `WM_ENDSESSION`. Both land in `close_window` and arrive here within
        //    one tick. Leaving the same way `[종료]` does matters: `drop(tray)` is what removes
        //    the icon, so a clean exit leaves no ghost in the notification area.
        if crate::close_window::close_requested() {
            eprintln!("[tray] close_requested -> exiting (installer upgrade or end of session)");
            drop(close_window);
            drop(tray);
            return ExitCode::SUCCESS;
        }

        // 0-bis. Did the pending control action answer?
        if let Some((rx, name)) = &action_pending {
            match rx.try_recv() {
                Ok(outcome) => {
                    let message = outcome.message();
                    eprintln!(
                        "[tray] action_result {name} {}",
                        crate::dashboard::one_line(&message)
                    );
                    last_result = Some(message);
                    state.last_result = last_result.clone();
                    action_pending = None;
                    last_poll = Instant::now() - POLL_INTERVAL;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    last_result = Some(format!("{name}: 조치 작업이 예기치 않게 중단되었습니다"));
                    state.last_result = last_result.clone();
                    action_pending = None;
                }
            }
        }

        // 1. Menu clicks.
        while let Ok(event) = MenuEvent::receiver().try_recv() {
            match model::command_for(&event.id.0, &state) {
                Command::Quit => {
                    // Dropping the icon removes it from the notification area.
                    drop(tray);
                    return ExitCode::SUCCESS;
                }
                Command::Ignored => {}
                // The dashboard runs in a child process and the loop does not wait for it:
                // the icon keeps polling while the window is open.
                Command::OpenDashboard => {
                    if let Err(err) = open_dashboard(&mut dashboard_child, Tab::Overview) {
                        last_result = Some(format!("dashboard: {err}"));
                        state.last_result = last_result.clone();
                    }
                }
                // The user answered a `notify` announcement. Installing means writing
                // Program Files and starting `msiexec`, so it goes through the elevated
                // one-shot exactly like the policy change does.
                Command::AppUpdateInstall { version } => {
                    let outcome = crate::app_update_install(Some(version.as_str()));
                    last_result = Some(outcome);
                    state.last_result = last_result.clone();
                }
                command => {
                    if let Some(action) = command.to_user_action() {
                        // One action at a time: another click while a UAC prompt or the elevated
                        // child is in flight is ignored rather than queued twice.
                        if action_pending.is_none() {
                            let program = crate::dashboard::run::tray_program();
                            let elevated = crate::elevate::is_elevated();
                            let out_dir = crate::paths::temp_dir();
                            let stamp = crate::elevate::now_ms();
                            last_result = Some(if elevated {
                                format!("{} 요청을 실행하는 중… (관리자 권한)", action.name())
                            } else {
                                format!(
                                    "{} 요청을 실행하는 중… (관리자 권한 승인 창이 뜨면 [예]를 눌러 주십시오)",
                                    action.name()
                                )
                            });
                            state.last_result = last_result.clone();
                            let (tx, rx) = std::sync::mpsc::channel();
                            let worker = action.clone();
                            std::thread::spawn(move || {
                                let outcome = crate::dashboard::run::action_outcome(
                                    &crate::dashboard::run::ShellLauncher,
                                    &program,
                                    &worker,
                                    elevated,
                                    &out_dir,
                                    stamp,
                                );
                                let _ = tx.send(outcome);
                            });
                            action_pending = Some((rx, action.name().to_string()));
                            last_poll = Instant::now() - POLL_INTERVAL;
                        }
                    }
                }
            }
        }

        // 2. Status poll. One connection per poll keeps the protocol trivial.
        if last_poll.elapsed() >= POLL_INTERVAL {
            last_poll = Instant::now();
            let now = Instant::now();
            let fetched = crate::fetch_status();
            // The connection state is tracked separately from the snapshot: a service that an
            // SCM restart brought back must be *announced*, and the previous session's frozen
            // PIDs must not silence the next incident (hardening wave 6, KH-085).
            let transition = tracker.observe(
                fetched.is_ok(),
                fetched.as_ref().err().map(String::as_str),
                now,
            );
            if transition.is_restored() {
                // A restarted service is a new session: the previous one's frozen PIDs must
                // not silence (or duplicate) the next incident's balloon.
                center.forget_session();
            }
            match transition {
                Transition::Restored {
                    outage,
                    failed_polls,
                } => {
                    eprintln!(
                        "[tray] service_reconnected outage_ms={} failed_polls={failed_polls}",
                        outage.as_millis()
                    );
                    last_result = Transition::Restored {
                        outage,
                        failed_polls,
                    }
                    .describe();
                }
                Transition::Lost { detail } => {
                    eprintln!("[tray] service_lost detail={detail}");
                    last_result = Transition::Lost { detail }.describe();
                }
                Transition::Unchanged => {}
            }
            match fetched {
                Ok(status) => state.apply_status(status),
                Err(err) => state.apply_error(err),
            }
            state.last_result = last_result.clone();

            // Notifications first: they describe what just changed, whatever the icon does
            // with it.
            let mut delivered = center.poll(&state, Instant::now(), &sink);
            // An outage that outlasts any restart or update is said once: the service that
            // would report it is the thing that is missing.
            let lasting = center.service_unreachable(tracker.current_outage(now));
            delivered += center.dispatch(lasting, &sink);
            if delivered > 0 {
                last_result = Some(format!("알림 {delivered}건 표시"));
                state.last_result = last_result.clone();
            }

            let menu = model::build_menu(&state);
            if menu != last_model {
                apply_model(&rows, &menu);
                last_model = menu;
            }
            if let Ok(icon) = build_icon(state.shield()) {
                let _ = tray.set_icon(Some(icon));
            }
            let _ = tray.set_tooltip(Some(state.tooltip()));
        }

        // 3. Pump the Win32 message queue (tray-icon's window proc lives here, and so does the
        //    balloon's: `NIN_BALLOONUSERCLICK` is turned into a queued tab by `notify`). The
        //    close window's procedure runs here too, which is why the flag is checked at the
        //    top of the next iteration rather than inside it.
        pump_messages();
        // The shell restarted (`explorer.exe` crashed, updated, or was killed): every icon in
        // the session is gone. `tray-icon` re-adds its own, and `notify` repairs the balloon
        // icon — this is where the shield's picture and tooltip are re-applied so what the
        // user sees is the current state and not a stale one from before the restart
        // (hardening wave 10, KH-099).
        if let Some(restarts) = notify::pump_shell_recovery() {
            eprintln!(
                "[tray] shell_restarted restarts={restarts} {}",
                notify::shell_stats_line()
            );
            if let Ok(icon) = build_icon(state.shield()) {
                let _ = tray.set_icon(Some(icon));
            }
            let _ = tray.set_tooltip(Some(state.tooltip()));
            // The menu ids are per-process and unchanged by a shell restart; only the
            // visible rows are rebuilt, which the poll above already does.
            last_poll = Instant::now() - POLL_INTERVAL;
        }
        // A click on a balloon opens the dashboard on the tab that can act on it. It is done
        // here, after the pump, because a window created inside a window procedure would run
        // a nested message loop and the shield colour would freeze until it closed.
        while let Some(target) = notify::take_pending_tab() {
            if let Err(err) = open_dashboard(&mut dashboard_child, Tab::from_target(target)) {
                last_result = Some(format!("dashboard: {err}"));
                state.last_result = last_result.clone();
            }
        }
        // The dashboard closed: refresh at once, as the old blocking call did when it returned
        // (the user may have resumed or terminated something in the window). A child that
        // failed to open its window says so through its exit code, since it has no console.
        if let Some(child) = dashboard_child.as_mut() {
            let waited = child.try_wait();
            if !crate::dashboard::still_open(&waited) {
                if let Ok(Some(status)) = waited {
                    if !status.success() {
                        last_result = Some(format!("dashboard: {status}"));
                    }
                }
                dashboard_child = None;
                last_poll = Instant::now() - POLL_INTERVAL;
            }
        }
        std::thread::sleep(PUMP_SLEEP);

        // Any click on the icon refreshes sooner.
        let mut clicked = false;
        while TrayIconEvent::receiver().try_recv().is_ok() {
            clicked = true;
        }
        if clicked {
            last_poll = Instant::now() - POLL_INTERVAL;
        }
    }
}

/// Starts the dashboard child on `tab` unless one still has its window open.
///
/// One window at a time, as when the tray blocked on it; a second request is dropped rather
/// than answered with a second ~110 MB process.
fn open_dashboard(child: &mut Option<std::process::Child>, tab: Tab) -> Result<(), String> {
    if let Some(running) = child {
        if crate::dashboard::still_open(&running.try_wait()) {
            return Ok(());
        }
    }
    *child = Some(crate::dashboard::spawn_child(tab)?);
    Ok(())
}

/// One-line description of an action outcome, shown on the status row.
///
/// Since issue #36 the loop renders outcomes through [`crate::elevate::ActionOutcome::message`]
/// (a standard-user click runs an elevated child); this helper stays for the rendering tests.
#[cfg(test)]
fn describe_reply(action: &str, reply: Result<ActionReply, String>) -> String {
    match reply {
        Ok(ActionReply::Confirmed(result)) => {
            if result.accepted {
                format!("{}: {}", result.action, result.detail)
            } else {
                format!("{} 거부됨: {}", result.action, result.detail)
            }
        }
        Ok(ActionReply::Unconfirmed(_)) => format!("{action}: 서비스 응답 확인 불가"),
        Err(err) => format!("{action}: {err}"),
    }
}

fn pump_messages() {
    let mut message = MSG::default();
    // SAFETY: plain message pump on the current thread.
    unsafe {
        while PeekMessageW(&mut message, None, 0, 0, PM_REMOVE).as_bool() {
            let _ = TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
}

fn build_icon(color: ShieldColor) -> Result<Icon, tray_icon::BadIcon> {
    Icon::from_rgba(model::render_icon_rgba(color), ICON_SIZE, ICON_SIZE)
}

fn create_tray(state: &TrayState, rows: &Rows) -> Result<TrayIcon, String> {
    let menu = Menu::new();
    let separator_top = PredefinedMenuItem::separator();
    let separator_middle = PredefinedMenuItem::separator();
    let separator_bottom = PredefinedMenuItem::separator();

    let items: [&dyn IsMenuItem; 9] = [
        &rows.status,
        &rows.recent,
        &rows.dashboard,
        &separator_top,
        &rows.resume,
        &rows.terminate,
        &separator_middle,
        &rows.host,
        &separator_bottom,
    ];
    for item in items {
        let _ = menu.append(item);
    }
    let _ = menu.append(&rows.quit);

    let icon = build_icon(state.shield()).map_err(|err| format!("icon: {err:?}"))?;
    TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip(state.tooltip())
        .with_icon(icon)
        .build()
        .map_err(|err| err.to_string())
}

/// Pushes the model's labels/enabled flags into the live menu items.
fn apply_model(rows: &Rows, menu: &MenuModel) {
    if let Some(row) = menu.item(model::ID_STATUS) {
        rows.status.set_text(&row.label);
        rows.status.set_enabled(row.enabled);
    }
    if let Some(row) = row_by_prefix(menu, model::ID_RECENT_ALERT) {
        rows.recent.set_text(&row.label);
    }
    if let Some(row) = menu.item(model::ID_OPEN_DASHBOARD) {
        rows.dashboard.set_text(&row.label);
        rows.dashboard.set_enabled(row.enabled);
    }
    if let Some(row) = row_by_prefix(menu, model::ID_RESUME_PREFIX) {
        rows.resume.set_text(&row.label);
        rows.resume.set_enabled(row.enabled);
    }
    if let Some(row) = row_by_prefix(menu, model::ID_TERMINATE_PREFIX) {
        rows.terminate.set_text(&row.label);
        rows.terminate.set_enabled(row.enabled);
    }
    if let Some(row) = menu.item(model::ID_HOST_TOGGLE) {
        rows.host.set_text(&row.label);
        rows.host.set_enabled(row.enabled);
    }
    if let Some(row) = menu.item(model::ID_QUIT) {
        rows.quit.set_text(&row.label);
        rows.quit.set_enabled(row.enabled);
    }
}

fn row_by_prefix<'a>(menu: &'a MenuModel, prefix: &str) -> Option<&'a MenuItemModel> {
    menu.items.iter().find(|item| item.id.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_core::ipc::ActionResult;

    #[test]
    fn an_accepted_action_is_rendered_with_its_detail() {
        let action = blackwall_core::ipc::UserAction::HostUnisolate;
        let text = describe_reply(
            action.name(),
            Ok(ActionReply::Confirmed(ActionResult::new(
                &action,
                None,
                true,
                "host_unisolate:ok",
                1,
            ))),
        );
        assert_eq!(text, "host_unisolate: host_unisolate:ok");
    }

    #[test]
    fn a_refused_action_is_rendered_as_refused() {
        let action = blackwall_core::ipc::UserAction::HostIsolate { reason: None };
        let text = describe_reply(
            action.name(),
            Ok(ActionReply::Confirmed(ActionResult::new(
                &action,
                None,
                false,
                "elevation_required",
                1,
            ))),
        );
        assert!(text.contains("거부됨"), "{text}");
        assert!(text.contains("elevation_required"), "{text}");
    }

    #[test]
    fn a_transport_error_is_rendered_verbatim() {
        let text = describe_reply("terminate", Err("pipe unavailable".to_string()));
        assert_eq!(text, "terminate: pipe unavailable");
    }
}
