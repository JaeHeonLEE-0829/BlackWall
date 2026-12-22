//! Tray notifications: what the user is told without opening the window.
//!
//! The shield's colour is silent. A user who is not looking at the notification area learns
//! nothing from an icon turning red, so the three moments that matter get a balloon:
//!
//! | moment | why it cannot wait |
//! | :--- | :--- |
//! | a process was frozen | the process is *still running but stopped*; the user must decide resume or terminate |
//! | host isolation ended | the network came back on its own — either the user asked, or something reconciled it behind their back |
//! | protection reported off | the detection loop says it is not protecting; doing nothing means believing a lie |
//! | `--doctor` failed | a check that protection depends on is broken |
//!
//! ## Why the policy is separate from the balloon
//!
//! `Shell_NotifyIconW` cannot be exercised on Linux, and a notification that fires on every
//! 2-second poll would be worse than none at all. So the decisions — "is this a new event?",
//! "has the cooldown passed?" — live here as plain data ([`NotificationCenter`]) and are
//! unit-tested on both platforms, while [`Sink`] is a one-method seam: the Windows balloon on
//! Windows, [`NullSink`] everywhere else.
//!
//! ## A balloon is a button
//!
//! The balloon says "[오탐: 재개] 또는 [프로세스 종료]를 골라 주십시오" and then disappears on its
//! own after a few seconds. Until wave 5 clicking it did nothing at all: the user read an
//! instruction and was left to find the tray menu themselves.
//!
//! `NIN_BALLOONUSERCLICK` now opens the dashboard **on the tab that can act on that balloon**
//! ([`tab_for`]). The decision is made here as data — kind → tab — and the Win32 window
//! procedure only forwards the shell's message to [`on_balloon_event`], because a callback
//! that arrives inside `PeekMessage` cannot open an `egui` window on the way through.
//!
//! ## Anti-spam is a correctness property, not politeness
//!
//! The tray polls the service every two seconds. A naive "frozen count > 0 → notify" would
//! show a balloon every two seconds for as long as the process stays frozen, which trains the
//! user to ignore the next one. So every event carries an identity (the PID *and* the freeze
//! timestamp), an identity is announced once, and the slower-changing states additionally
//! share a cooldown per kind.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::model::image_name;
use crate::model::TrayState;

/// Minimum spacing between two notifications of the same kind.
pub const DEFAULT_COOLDOWN: Duration = Duration::from_secs(300);
/// Spacing for `--doctor` failures: a repeated check every few minutes is normal, a balloon
/// every few minutes is not.
///
/// Used by the dashboard (Windows-only), which is why the host build needs the allowance.
#[cfg_attr(not(windows), allow(dead_code))]
pub const DOCTOR_COOLDOWN: Duration = Duration::from_secs(1_800);
/// How many identities are remembered before the oldest are forgotten.
///
/// Bounded on purpose: a tray that runs for a month must not grow a set of every freeze it
/// ever saw. When the map is full the oldest entry goes, which at worst allows one duplicate.
const MAX_REMEMBERED: usize = 256;

/// What happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationKind {
    /// A process was suspended and is waiting for the user's decision.
    ThreatFrozen,
    /// Host-wide isolation was lifted.
    IsolationCleared,
    /// The service reports that it is not protecting.
    ProtectionLost,
    /// A `--doctor` run ended in a failure.
    DoctorFailed,
    /// A newer BlackWall is published (the program update, issue #5).
    AppUpdateAvailable,
}

impl NotificationKind {
    /// Every kind (the alert file stores the name and reads it back through this).
    pub const ALL: [NotificationKind; 5] = [
        Self::ThreatFrozen,
        Self::IsolationCleared,
        Self::ProtectionLost,
        Self::DoctorFailed,
        Self::AppUpdateAvailable,
    ];

    /// Stable name for `--print-notify` and the tests.
    pub const fn name(self) -> &'static str {
        match self {
            Self::ThreatFrozen => "threat_frozen",
            Self::IsolationCleared => "isolation_cleared",
            Self::ProtectionLost => "protection_lost",
            Self::DoctorFailed => "doctor_failed",
            Self::AppUpdateAvailable => "app_update_available",
        }
    }
}

impl NotificationKind {
    /// The dashboard tab that can act on this balloon.
    ///
    /// The mapping follows the buttons each tab actually shows, not the topic of the message:
    /// a freeze is announced with "[오탐: 재개] 또는 [프로세스 종료]", and those two buttons live
    /// on the overview tab — sending the user to the recovery wizard would honour the tab name
    /// and break the promise in the balloon.
    pub const fn target_tab(self) -> TargetTab {
        match self {
            Self::ThreatFrozen | Self::IsolationCleared => TargetTab::Overview,
            Self::ProtectionLost | Self::DoctorFailed => TargetTab::Doctor,
            // The install row lives in the tray menu, not in a tab; the overview is the screen
            // that says what version is running, which is the closest thing to an answer.
            Self::AppUpdateAvailable => TargetTab::Overview,
        }
    }
}

/// The dashboard tab a balloon click opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(dead_code)]
pub enum TargetTab {
    /// Protection status and threat response (the freeze banner, resume/terminate).
    Overview,
    /// The extracted-key recovery wizard.
    Recover,
    /// `--doctor` self-diagnostics.
    Doctor,
}

impl TargetTab {
    /// Stable id shared with `dashboard::Tab::id()`; `--print-notify` prints it.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Recover => "recover",
            Self::Doctor => "doctor",
        }
    }
}

/// The tab a balloon of `kind` opens.
pub const fn tab_for(kind: NotificationKind) -> TargetTab {
    kind.target_tab()
}

/// What the shell said about the balloon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum BalloonEvent {
    /// The balloon was displayed.
    Shown,
    /// The user clicked it (or the action button on it).
    Clicked,
    /// It disappeared on its own.
    TimedOut,
    /// It was hidden (another balloon replaced it).
    Hidden,
}

/// `NIN_BALLOONSHOW` / `HIDE` / `TIMEOUT` / `USERCLICK`, from `shellapi.h`.
///
/// Spelled out here instead of imported from `windows` so the classification (and its tests)
/// build on Linux, where the notification area does not exist.
#[cfg_attr(not(windows), allow(dead_code))]
pub const NIN_BALLOONSHOW: u32 = 0x0402;
/// `NIN_BALLOONHIDE`.
#[cfg_attr(not(windows), allow(dead_code))]
pub const NIN_BALLOONHIDE: u32 = 0x0403;
/// `NIN_BALLOONTIMEOUT`.
#[cfg_attr(not(windows), allow(dead_code))]
pub const NIN_BALLOONTIMEOUT: u32 = 0x0404;
/// `NIN_BALLOONUSERCLICK`.
#[cfg_attr(not(windows), allow(dead_code))]
pub const NIN_BALLOONUSERCLICK: u32 = 0x0405;

/// Classifies one `NIN_*` code.
#[cfg_attr(not(windows), allow(dead_code))]
pub const fn classify_event(code: u32) -> Option<BalloonEvent> {
    match code {
        NIN_BALLOONSHOW => Some(BalloonEvent::Shown),
        NIN_BALLOONHIDE => Some(BalloonEvent::Hidden),
        NIN_BALLOONTIMEOUT => Some(BalloonEvent::TimedOut),
        NIN_BALLOONUSERCLICK => Some(BalloonEvent::Clicked),
        _ => None,
    }
}

/// Finds the `NIN_*` code in a notification message.
///
/// A version-4 icon delivers the event in the **high** word of `lParam` (the low word carries
/// the icon id); a pre-4 icon delivers the whole message as `lParam`. Both are accepted, and
/// so is a message that arrives with the code in the low word, because a tray that guesses one
/// layout is a tray whose balloon does nothing on the shell that uses the other.
#[cfg_attr(not(windows), allow(dead_code))]
pub const fn event_in_word(value: i64) -> Option<BalloonEvent> {
    let low = (value as u64 & 0xFFFF) as u32;
    let high = ((value as u64 >> 16) & 0xFFFF) as u32;
    match (classify_event(high), classify_event(low)) {
        (Some(event), _) => Some(event),
        (None, Some(event)) => Some(event),
        (None, None) => None,
    }
}

/// The most recent balloon the user could click.
///
/// The shell identifies a balloon icon, not a balloon: `NIN_BALLOONUSERCLICK` carries no
/// payload, so the click means "the one you showed last". Recording it at dispatch time is the
/// only way to know which tab to open.
static LAST_SHOWN: std::sync::Mutex<Option<NotificationKind>> = std::sync::Mutex::new(None);

/// Dashboard tabs a click asked for and nobody has opened yet.
static PENDING_TABS: std::sync::Mutex<Vec<TargetTab>> = std::sync::Mutex::new(Vec::new());

/// Records the balloon that is on screen (`dispatch` calls this).
pub fn remember_shown(kind: NotificationKind) {
    if let Ok(mut slot) = LAST_SHOWN.lock() {
        *slot = Some(kind);
    }
}

/// The balloon currently on screen, if any.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn last_shown() -> Option<NotificationKind> {
    LAST_SHOWN.lock().ok().and_then(|slot| *slot)
}

/// Folds one shell event in. A click queues the matching tab and returns it; anything else
/// returns `None`. Called from the window procedure, so it must never block or panic.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn on_balloon_event(event: BalloonEvent) -> Option<TargetTab> {
    if event != BalloonEvent::Clicked {
        return None;
    }
    let kind = last_shown()?;
    let tab = tab_for(kind);
    if let Ok(mut pending) = PENDING_TABS.lock() {
        // One click, one window. A second identical click before the loop drains is the
        // shell repeating itself (two messages for one press), not two windows.
        if pending.last() != Some(&tab) {
            pending.push(tab);
        }
    }
    Some(tab)
}

/// The next tab a click asked for, consumed.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn take_pending_tab() -> Option<TargetTab> {
    let mut pending = PENDING_TABS.lock().ok()?;
    if pending.is_empty() {
        return None;
    }
    Some(pending.remove(0))
}

/// How many clicks are waiting (tests, `--print-notify`).
#[allow(dead_code)]
pub fn pending_tabs() -> usize {
    PENDING_TABS
        .lock()
        .map(|pending| pending.len())
        .unwrap_or(0)
}

/// Forgets the queue and the on-screen balloon (tests, and a session that needs a clean slate).
#[allow(dead_code)]
pub fn clear_balloon_state() {
    if let Ok(mut pending) = PENDING_TABS.lock() {
        pending.clear();
    }
    if let Ok(mut slot) = LAST_SHOWN.lock() {
        *slot = None;
    }
}

/// Balloon icon (Windows `NIIF_*`).
///
/// `Info` is part of the mapping even though today every message is a warning or an error:
/// a notification kind that is merely informative (an update applied, a scan finished) must
/// not have to add a variant to this enum to say so.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Information.
    Info,
    /// Needs attention.
    Warning,
    /// A threat or a broken protection.
    Error,
}

impl Level {
    /// Stable name for the dump.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// One balloon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// Why it is shown.
    pub kind: NotificationKind,
    /// Bold line (Windows title length limit is 63 characters).
    pub title: String,
    /// Body (Windows truncates at 255 characters).
    pub body: String,
    /// Icon.
    pub level: Level,
}

impl Notification {
    /// Builds one, trimming both texts to what the shell can display.
    pub fn new(
        kind: NotificationKind,
        level: Level,
        title: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            title: clamp(title.into(), 63),
            body: clamp(body.into(), 255),
            level,
        }
    }

    /// `note kind=threat_frozen level=error title=… body=…` for the headless dump.
    pub fn render_line(&self) -> String {
        format!(
            "note kind={} level={} title={} body={}",
            self.kind.name(),
            self.level.name(),
            one_line(&self.title),
            one_line(&self.body)
        )
    }
}

/// One place a balloon can go.
pub trait Sink {
    /// Shows `note`; an error means "not shown", never a crash.
    fn show(&self, note: &Notification) -> Result<(), String>;
}

/// A sink for hosts without a notification area (Linux tests, `--print-notify`).
#[derive(Debug, Default, Clone, Copy)]
pub struct NullSink;

impl Sink for NullSink {
    fn show(&self, _note: &Notification) -> Result<(), String> {
        Ok(())
    }
}

/// Decides which balloons are due.
///
/// Feed it every poll ([`Self::observe`]); it answers with the ones that are new and outside
/// their cooldown, and remembers what it has said.
#[derive(Debug, Clone)]
pub struct NotificationCenter {
    cooldown: Duration,
    /// Last time a balloon of one identity was sent.
    sent: HashMap<String, Instant>,
    /// Ordering for [`MAX_REMEMBERED`] eviction (oldest first).
    order: Vec<String>,
    /// The isolation state seen on the previous poll (`None` before the first answer).
    was_isolated: Option<bool>,
    /// The protection flag seen on the previous poll.
    was_protected: Option<bool>,
    /// Version whose update balloon was already shown (one balloon per release).
    announced_update: Option<String>,
    /// `true` once the current outage was announced (one balloon per outage).
    outage_announced: bool,
    /// Everything this center ever dispatched (tests and `--notify-selftest`).
    shown: Vec<Notification>,
}

impl Default for NotificationCenter {
    fn default() -> Self {
        Self::new(DEFAULT_COOLDOWN)
    }
}

impl NotificationCenter {
    /// A center with an explicit cooldown.
    pub fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            sent: HashMap::new(),
            order: Vec::new(),
            was_isolated: None,
            was_protected: None,
            announced_update: None,
            outage_announced: false,
            shown: Vec::new(),
        }
    }

    /// Everything dispatched so far, oldest first.
    pub fn history(&self) -> &[Notification] {
        &self.shown
    }

    /// The service restarted: forget what belonged to the previous session.
    ///
    /// Frozen-PID identities are meaningless after a restart (the new service froze nothing,
    /// and the old PIDs are likely recycled), and the isolation/protection baselines must be
    /// re-learned so the first snapshot of the new session is a baseline rather than a
    /// "protection lost" transition. Cooldowns for `doctor_failed` and similar stay: those
    /// describe the host, not the service process (hardening wave 6, KH-085).
    #[allow(dead_code)]
    pub fn forget_session(&mut self) {
        self.sent.retain(|key, _| !key.starts_with("frozen:"));
        self.order.retain(|key| !key.starts_with("frozen:"));
        self.was_isolated = None;
        self.was_protected = None;
    }

    /// The cooldown this center applies.
    pub fn cooldown(&self) -> Duration {
        self.cooldown
    }

    /// Folds one status poll in and returns the balloons that are due.
    ///
    /// A poll that failed (the service is unreachable) changes nothing: an unreachable
    /// service is not the same event as an unprotected one, and it is already visible as the
    /// amber shield.
    pub fn observe(&mut self, state: &TrayState, now: Instant) -> Vec<Notification> {
        let mut due = Vec::new();

        // 0. A newer program version. Deliberately *before* the connection gate: the file the
        //    service writes outlives it, and an upgrade in progress is the one moment the
        //    service is not answering at all.
        if let Some(update) = state.app_update.as_ref() {
            let already = self.announced_update.as_deref();
            if update.wants_notification(already) {
                if let Some(release) = update.available.as_ref() {
                    let driver = if release.driver_changed {
                        " 커널 드라이버가 바뀌는 릴리즈입니다. VM 확인 뒤 직접 설치해 주십시오."
                    } else {
                        " 트레이 메뉴의 [새 버전 … 설치]에서 설치할 수 있습니다."
                    };
                    self.announced_update = Some(release.version.clone());
                    due.push(Notification::new(
                        NotificationKind::AppUpdateAvailable,
                        Level::Info,
                        format!("새 버전 {}이 있습니다", release.version),
                        format!("현재 {}.{driver}", update.current_version),
                    ));
                }
            }
        }

        let Some(status) = state.status.as_ref().filter(|_| state.connected) else {
            return due;
        };

        // 1. New freezes. The identity is PID *and* freeze time: the same PID frozen again an
        //    hour later is a new event, the same freeze seen on ten polls is not.
        for process in &status.frozen_processes {
            let key = format!("frozen:{}:{}", process.pid, process.frozen_at_ms);
            if !self.due(&key, now) {
                continue;
            }
            self.mark(&key, now);
            // Issue #35: a process whose suspend failed but whose WFP block landed is not
            // frozen — the balloon says what was done and which action lifts it.
            let (title, hint) = if process.suspended {
                (
                    "위협 감지 — 프로세스 동결",
                    "[오탐: 재개] 또는 [프로세스 종료]를 골라 주십시오",
                )
            } else {
                (
                    "위협 감지 — 네트워크 차단(동결 실패)",
                    "[오탐: 격리 해제] 또는 [프로세스 종료]를 골라 주십시오",
                )
            };
            due.push(Notification::new(
                NotificationKind::ThreatFrozen,
                Level::Error,
                title,
                format!(
                    "{} (PID {}) 점수 {} · {hint}",
                    image_name(&process.image_path),
                    process.pid,
                    process.score
                ),
            ));
        }

        // 2. Isolation lifted.
        if self.was_isolated == Some(true)
            && !status.host_isolated
            && self.due("isolation_cleared", now)
        {
            self.mark("isolation_cleared", now);
            due.push(Notification::new(
                NotificationKind::IsolationCleared,
                Level::Warning,
                "호스트 격리 해제됨",
                "네트워크 격리가 풀렸습니다. 직접 해제한 것이 아니라면 [호스트 전체 격리]를 다시 켜 주십시오.",
            ));
        }

        // 3. Protection reported off.
        if self.was_protected == Some(true) && !status.protected && self.due("protection_lost", now)
        {
            self.mark("protection_lost", now);
            due.push(Notification::new(
                NotificationKind::ProtectionLost,
                Level::Error,
                "보호가 중단되었습니다",
                "서비스가 스스로를 보호 중이라고 보고하지 않습니다. `blackwall-svc --doctor` 로 확인해 주십시오.",
            ));
        }

        self.was_isolated = Some(status.host_isolated);
        self.was_protected = Some(status.protected);
        due
    }

    /// A `--doctor` run ended: notify if it failed.
    pub fn doctor(&mut self, overall: &str, failed: usize, now: Instant) -> Vec<Notification> {
        if !overall.eq_ignore_ascii_case("FAIL") && failed == 0 {
            return Vec::new();
        }
        if !self.due("doctor_failed", now) {
            return Vec::new();
        }
        self.mark("doctor_failed", now);
        vec![Notification::new(
            NotificationKind::DoctorFailed,
            Level::Error,
            "자가진단 실패",
            format!(
                "치명적 점검 {failed}건이 실패했습니다. [보호 상태 열기] → 자가진단에서 확인해 주십시오."
            ),
        )]
    }

    /// The service has not answered for `outage` (`None` while it answers): say so once, when
    /// the outage has outlasted any restart or update.
    ///
    /// Kept out of [`Self::observe`], which never speaks about a failed poll: the amber shield
    /// covers a short outage. A lasting one is the only state nothing else reports — the
    /// service that would report it is the thing that is missing.
    #[allow(dead_code)]
    pub fn service_unreachable(&mut self, outage: Option<Duration>) -> Vec<Notification> {
        let Some(outage) = outage else {
            self.outage_announced = false;
            return Vec::new();
        };
        if self.outage_announced || outage < crate::reconnect::OUTAGE_NOTICE_AFTER {
            return Vec::new();
        }
        self.outage_announced = true;
        vec![Notification::new(
            NotificationKind::ProtectionLost,
            Level::Warning,
            "BlackWall 서비스 연결 끊김",
            format!(
                "{}분째 서비스가 응답하지 않아 보호 상태를 확인할 수 없습니다. 관리자 명령 창에서 `sc query BlackWall`로 확인하고, 멈춰 있으면 `sc start BlackWall`로 시작해 주십시오.",
                outage.as_secs() / 60
            ),
        )]
    }

    /// Sends what is due and records it in the history.
    ///
    /// A sink that errors is counted as *not* delivered but still remembered, so a host
    /// without a notification area does not retry the same balloon on every poll.
    pub fn dispatch(&mut self, notes: Vec<Notification>, sink: &dyn Sink) -> usize {
        let mut delivered = 0;
        for note in notes {
            if sink.show(&note).is_ok() {
                delivered += 1;
                // The click has no payload: the balloon on screen is the target.
                remember_shown(note.kind);
            }
            self.shown.push(note);
        }
        delivered
    }

    /// One poll: observe, then dispatch. Returns how many balloons reached the sink.
    pub fn poll(&mut self, state: &TrayState, now: Instant, sink: &dyn Sink) -> usize {
        let due = self.observe(state, now);
        self.dispatch(due, sink)
    }

    /// `true` when this identity may speak again.
    fn due(&self, key: &str, now: Instant) -> bool {
        match self.sent.get(key) {
            Some(at) => now.saturating_duration_since(*at) >= self.cooldown,
            None => true,
        }
    }

    fn mark(&mut self, key: &str, now: Instant) {
        self.sent.insert(key.to_string(), now);
        self.order.push(key.to_string());
        while self.order.len() > MAX_REMEMBERED {
            let oldest = self.order.remove(0);
            if !self.order.contains(&oldest) {
                self.sent.remove(&oldest);
            }
        }
    }
}

/// `true` when a freeze is new enough to announce (used by the headless dump).
pub fn describe_history(center: &NotificationCenter) -> String {
    if center.history().is_empty() {
        return "note none\n".to_string();
    }
    let mut out = String::new();
    for note in center.history() {
        out.push_str(&note.render_line());
        out.push('\n');
    }
    out
}

fn clamp(text: String, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text;
    }
    text.chars()
        .take(max_chars.saturating_sub(1))
        .collect::<String>()
        + "…"
}

fn one_line(text: &str) -> String {
    text.replace(['\r', '\n'], " ").trim().to_string()
}

// ---------------------------------------------------------------------------------------
// The Windows balloon
// ---------------------------------------------------------------------------------------

/// Creates the hidden window a notification icon needs, at most once per process.
///
/// `Shell_NotifyIconW` identifies an icon by a window handle and a per-window id, so a
/// process that wants a balloon needs a window of its own — `tray-icon` keeps its handle
/// private. That window is **hidden but top-level**: a message-only window (`HWND_MESSAGE`)
/// could not be reached by the shell's `TaskbarCreated` broadcast, and then the icon would
/// never come back after `explorer.exe` restarts (hardening wave 10, [`crate::taskbar`]).
///
/// It is never shown: no `WS_VISIBLE`, zero size, tool-window and no-activation styles, so it
/// appears in no taskbar, no Alt+Tab and no click area.
#[cfg(windows)]
mod balloon {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Mutex, OnceLock};

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_INFO, NIF_SHOWTIP, NIF_STATE, NIIF_ERROR, NIIF_INFO, NIIF_WARNING,
        NIM_ADD, NIM_MODIFY, NIS_HIDDEN, NOTIFYICONDATAW, NOTIFYICONDATAW_0,
    };
    use windows::Win32::UI::WindowsAndMessaging::RegisterWindowMessageW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassW, HMENU, WNDCLASSW,
        WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP,
    };

    use super::{Level, Notification, Sink};
    use crate::taskbar::{Action, ShellRecovery};

    /// Id of the notification-only icon inside the hidden window (any non-zero value).
    const BUBBLE_ID: u32 = 0x424C_0001;
    /// Registered message the shell sends for this icon's balloon events.
    ///
    /// A registered message (not `WM_APP + n`) is the documented way for one process' icon to
    /// hear about its own balloon: the value is looked up in the system table, so two versions
    /// of BlackWall, or another application, cannot collide with it.
    const CALLBACK_NAME: &str = "BlackWallBalloonCallback";
    /// Registered message the shell broadcasts when the taskbar (re)appears.
    const TASKBAR_CREATED_NAME: &str = "TaskbarCreated";

    /// The hidden window and the callback message id it listens for.
    static WINDOW: OnceLock<Option<(isize, u32)>> = OnceLock::new();
    /// `TaskbarCreated` message id (0 when it could not be registered).
    static TASKBAR_CREATED: OnceLock<u32> = OnceLock::new();
    /// Restarts seen but not yet handled. The window procedure only counts; every shell call
    /// happens on the caller's thread (see [`pump_shell_recovery`]).
    static PENDING_RESTARTS: AtomicU32 = AtomicU32::new(0);
    /// The decision table shared by the window procedure and the repair path.
    static SHELL: Mutex<ShellRecovery> = Mutex::new(ShellRecovery::new());

    /// Milliseconds since the Unix epoch (the clock the state machine measures with).
    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
    }

    /// The `TaskbarCreated` message id for this session.
    fn taskbar_created() -> u32 {
        *TASKBAR_CREATED.get_or_init(|| {
            let name = windows::core::HSTRING::from(TASKBAR_CREATED_NAME);
            // SAFETY: a NUL-terminated registered string; the system returns a message id or 0.
            unsafe { RegisterWindowMessageW(PCWSTR(name.as_ptr())) }
        })
    }

    /// Runs `body` with the shared state, recovering from a poisoned lock.
    ///
    /// A panic while holding it would only mean some counters were half updated; refusing to
    /// put the icon back because of that would turn a bug into a missing security tray icon.
    fn with_shell<T>(body: impl FnOnce(&mut ShellRecovery) -> T) -> T {
        let mut guard = SHELL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        body(&mut guard)
    }

    /// Counters for the tray log (`taskbar restarts=…`).
    pub fn shell_stats_line() -> String {
        with_shell(|shell| shell.describe())
    }

    /// The window procedure: routes the balloon's own messages into the notification policy and
    /// passes everything else to the default procedure.
    ///
    /// It must not open a window here (an `egui` window created inside `PeekMessage` runs a
    /// nested message loop and the tray stops polling), so a click only queues the tab; the
    /// tray loop drains it ([`super::take_pending_tab`]).
    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let callback = match WINDOW.get() {
            Some(Some((_, callback))) => *callback,
            // The window exists before `WINDOW` is filled in; nothing to route yet.
            _ => 0,
        };
        let event = if callback != 0 && message == callback {
            // Version 4: the event is in the high word, the icon id in the low word.
            super::event_in_word(lparam.0 as i64)
        } else if message == super::NIN_BALLOONUSERCLICK {
            // Pre-4 layout, or a shell that posts the legacy message directly.
            Some(super::BalloonEvent::Clicked)
        } else {
            None
        };
        if let Some(event) = event {
            let _ = super::on_balloon_event(event);
            return LRESULT(0);
        }
        // The shell restarted and broadcast `TaskbarCreated`: every notification-area icon in
        // the session is gone, this process' included. Only count it here — `NIM_ADD` inside a
        // window procedure can re-enter this procedure through the shell, and the tray loop is
        // already pumping every 50 ms ([`pump_shell_recovery`]).
        let taskbar = taskbar_created();
        if taskbar != 0 && message == taskbar {
            PENDING_RESTARTS.fetch_add(1, Ordering::SeqCst);
            return LRESULT(0);
        }
        unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
    }

    /// The hidden top-level window, created on first use.
    fn window() -> Option<HWND> {
        WINDOW
            .get_or_init(|| {
                // SAFETY: a hidden top-level window with our own procedure, created on the
                // caller's thread and never destroyed (the process lifetime is its lifetime,
                // and the tray's own loop pumps its messages).
                unsafe {
                    let module = GetModuleHandleW(None).ok()?;
                    let instance = HINSTANCE(module.0);
                    let class = windows::core::HSTRING::from("BlackWallToast");
                    let wndclass = WNDCLASSW {
                        lpfnWndProc: Some(wnd_proc),
                        hInstance: instance,
                        lpszClassName: PCWSTR(class.as_ptr()),
                        ..Default::default()
                    };
                    if RegisterClassW(&wndclass) == 0 {
                        // Already registered by an earlier window in this process is fine.
                    }
                    let created = CreateWindowExW(
                        // Tool window + no activation + never shown: a top-level window that
                        // the shell's broadcast can reach and that nobody can see. A
                        // message-only window would be invisible to the broadcast, which is
                        // what used to lose this icon for good (KH-099).
                        WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                        PCWSTR(class.as_ptr()),
                        PCWSTR(class.as_ptr()),
                        WS_POPUP,
                        0,
                        0,
                        0,
                        0,
                        None,
                        HMENU::default(),
                        instance,
                        None,
                    )
                    .ok()?;
                    // The balloon's callback: `RegisterWindowMessageW` returns a value unique
                    // to this name for the session. `0` means the message could not be
                    // registered, in which case the icon still shows balloons but no click is
                    // routed — the tray menu remains the fallback.
                    let name = windows::core::HSTRING::from(CALLBACK_NAME);
                    let callback = RegisterWindowMessageW(PCWSTR(name.as_ptr()));
                    // Register the notification-only icon: hidden in the overflow area, but
                    // still able to show a balloon.
                    if !add_icon(created, callback) {
                        let _ = DestroyWindow(created);
                        return None;
                    }
                    Some((created.0 as isize, callback))
                }
            })
            .map(|(raw, callback)| (HWND(raw as *mut core::ffi::c_void), callback))
            .map(|(hwnd, _)| hwnd)
    }

    /// Adds the hidden notification icon to the shell's notification area.
    ///
    /// Called once when the window is created and again after a shell restart: the icon is
    /// session state owned by `explorer.exe`, so a new shell knows nothing about it.
    fn add_icon(hwnd: HWND, callback: u32) -> bool {
        let data = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: BUBBLE_ID,
            uFlags: NIF_STATE | NIF_SHOWTIP,
            dwState: NIS_HIDDEN,
            dwStateMask: NIS_HIDDEN,
            uCallbackMessage: callback,
            Anonymous: NOTIFYICONDATAW_0 { uVersion: 4 },
            ..Default::default()
        };
        // SAFETY: the handle comes from a window this process created and the struct is fully
        // initialised on the stack.
        unsafe { Shell_NotifyIconW(NIM_ADD, &data) }.as_bool()
    }

    /// Handles every shell restart seen so far; returns how many were handled.
    ///
    /// The tray loop calls this on each iteration, and [`show`] calls it before a balloon, so
    /// the icon is back before anything needs it — whether the user is looking at the tray or
    /// the tray is sitting behind an open dashboard window.
    pub fn pump_shell_recovery() -> Option<u32> {
        let pending = PENDING_RESTARTS.swap(0, Ordering::SeqCst);
        let (hwnd, callback) = match WINDOW.get().and_then(|slot| *slot) {
            Some((raw, callback)) => (HWND(raw as *mut core::ffi::c_void), callback),
            // No window yet: the next balloon creates it with its icon already in place.
            None => return (pending > 0).then_some(pending),
        };
        let now = now_ms();
        let mut handled = false;
        if pending > 0 {
            match with_shell(|shell| shell.on_restarts(pending, now)) {
                Action::ReAdd => {
                    if add_icon(hwnd, callback) {
                        handled = true;
                    } else {
                        with_shell(ShellRecovery::note_readd_failed);
                    }
                }
                Action::Deferred { .. } => {}
            }
        }
        // A re-add that was folded into the spacing becomes due here, on a later iteration.
        if !handled && with_shell(|shell| shell.take_deferred(now_ms())) {
            if add_icon(hwnd, callback) {
                handled = true;
            } else {
                with_shell(ShellRecovery::note_readd_failed);
            }
        }
        (pending > 0 || handled).then_some(pending)
    }

    /// `NIM_MODIFY` failed: repair the icon once (see [`crate::taskbar`]) and retry.
    fn repair_icon(hwnd: HWND, callback: u32) -> bool {
        if !with_shell(|shell| shell.on_balloon_failed(now_ms())) {
            return false;
        }
        add_icon(hwnd, callback)
    }

    fn wide_fixed<const N: usize>(text: &str) -> [u16; N] {
        let mut buffer = [0u16; N];
        // One code unit is reserved for the terminator, which the zeroed buffer already holds.
        for (slot, unit) in buffer.iter_mut().take(N - 1).zip(text.encode_utf16()) {
            *slot = unit;
        }
        buffer
    }

    /// Shows one balloon through the shell notification icon.
    pub fn show(note: &Notification) -> Result<(), String> {
        // A shell restart that happened between two polls is handled here first: the balloon
        // is about to need the icon, and `NIM_MODIFY` cannot resurrect one the new shell never
        // heard of.
        let _ = pump_shell_recovery();
        let Some(hwnd) = window() else {
            return Err("no notification window (the shell refused the icon)".to_string());
        };
        let callback = WINDOW
            .get()
            .and_then(|slot| *slot)
            .map(|(_, id)| id)
            .unwrap_or(0);
        let info_flags = match note.level {
            Level::Info => NIIF_INFO,
            Level::Warning => NIIF_WARNING,
            Level::Error => NIIF_ERROR,
        };
        let data = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: BUBBLE_ID,
            uFlags: NIF_INFO,
            szInfo: wide_fixed::<256>(&note.body),
            szInfoTitle: wide_fixed::<64>(&note.title),
            dwInfoFlags: info_flags,
            uCallbackMessage: callback,
            Anonymous: NOTIFYICONDATAW_0 { uVersion: 4 },
            ..Default::default()
        };
        // SAFETY: the handle comes from a window this process created and the struct is
        // fully initialised on the stack.
        if unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) }.as_bool() {
            return Ok(());
        }
        // `NIM_MODIFY` says "there is no such icon", which is exactly what a shell restart
        // leaves behind. Re-add it once and retry; the spacing in [`crate::taskbar`] keeps a
        // permanently broken shell from turning every poll into an `NIM_ADD`.
        if repair_icon(hwnd, callback) && unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) }.as_bool()
        {
            return Ok(());
        }
        Err("Shell_NotifyIconW(NIM_MODIFY) failed".to_string())
    }

    /// The balloon sink used by the tray and the dashboard.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct BalloonSink;

    impl Sink for BalloonSink {
        fn show(&self, note: &Notification) -> Result<(), String> {
            show(note)
        }
    }
}

/// The tray's sink: stores the alert and raises the BlackWall toast (a child process, like
/// the dashboard). The shell balloon is the fallback when the toast cannot start.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct ToastSink;

#[cfg(windows)]
impl Sink for ToastSink {
    fn show(&self, note: &Notification) -> Result<(), String> {
        let alert = crate::alert::Alert::from_note(note, crate::alert::now_ms());
        let toast = crate::alert::save_to(&crate::alert::path(), &alert)
            .and_then(|()| crate::toast::spawn_child());
        match toast {
            Ok(()) => Ok(()),
            Err(err) => {
                eprintln!("[tray] toast_unavailable detail={err} -> balloon");
                balloon::show(note)
            }
        }
    }
}

/// Handles shell restarts seen by the toast window; `None` when there were none.
///
/// Exposed for the tray loop, which re-applies the shield's icon and tooltip after a restart
/// (this process' own icon is `tray-icon`'s, but the picture the user sees must be the current
/// one, not the one from before `explorer.exe` died).
#[cfg(windows)]
pub use balloon::{pump_shell_recovery, shell_stats_line};

/// The sink the dashboard uses for a failed `--doctor` run.
///
/// A balloon on Windows, a no-op elsewhere: the same decision code runs on every platform,
/// which is what makes the rate limiting testable on Linux. Only the Windows window calls
/// it, so the host build sees it as unused.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn doctor_sink() -> Box<dyn Sink> {
    #[cfg(windows)]
    {
        Box::new(balloon::BalloonSink)
    }
    #[cfg(not(windows))]
    {
        Box::new(NullSink)
    }
}

/// A sink that records what it was asked to show (tests and `--notify-selftest`).
#[derive(Debug, Default)]
pub struct RecordingSink {
    /// Every note that reached it.
    pub shown: std::sync::Mutex<Vec<Notification>>,
    /// When set, every call fails (the "no notification area" case).
    pub fail: bool,
}

#[allow(dead_code)]
impl RecordingSink {
    /// A sink that always refuses.
    pub fn failing() -> Self {
        Self {
            shown: std::sync::Mutex::new(Vec::new()),
            fail: true,
        }
    }

    /// How many notes arrived.
    pub fn count(&self) -> usize {
        self.shown.lock().map(|shown| shown.len()).unwrap_or(0)
    }

    /// The lines a dump would print.
    pub fn render(&self) -> String {
        let mut out = String::new();
        if let Ok(shown) = self.shown.lock() {
            for note in shown.iter() {
                out.push_str(&note.render_line());
                out.push('\n');
            }
        }
        out
    }
}

impl Sink for RecordingSink {
    fn show(&self, note: &Notification) -> Result<(), String> {
        if self.fail {
            return Err("no notification area".to_string());
        }
        if let Ok(mut shown) = self.shown.lock() {
            shown.push(note.clone());
        }
        Ok(())
    }
}

/// The scripted sequence `--notify-selftest` prints, and what the Windows smoke test asserts.
///
/// Four polls of a scripted state machine with fixed timestamps and a recording sink: a
/// freeze, the same freeze again (no second balloon), isolation engaged then lifted, and a
/// failed doctor run. Deterministic on purpose — no service, no clock, no shell.
pub fn selftest_lines() -> Vec<String> {
    use blackwall_core::ipc::{FrozenProcess, StatusSnapshot};

    fn frozen(pid: u32, at: u64) -> FrozenProcess {
        FrozenProcess {
            pid,
            group_id: u64::from(pid),
            image_path: format!(r"C:\BlackWallSandbox\sim_{pid}.exe"),
            score: 125,
            frozen_at_ms: at,
            dump_path: None,
            quarantine_dir: None,
            suspended: true,
        }
    }

    fn state(frozen: Vec<FrozenProcess>, isolated: bool) -> TrayState {
        let mut state = TrayState::disconnected("selftest");
        state.apply_status(StatusSnapshot {
            protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
            service_version: "selftest".to_string(),
            protected: true,
            host_isolated: isolated,
            uptime_secs: 60,
            frozen_processes: frozen,
            active_alerts: 0,
            watched_directories: Vec::new(),
            captured_at_ms: 0,
            frozen_truncated: 0,
        });
        state
    }

    let mut center = NotificationCenter::new(Duration::from_secs(60));
    let sink = RecordingSink::default();
    let t0 = Instant::now();
    center.poll(&state(vec![frozen(4242, 111)], false), t0, &sink);
    // The same freeze on the next poll: remembered, so no second balloon.
    center.poll(
        &state(vec![frozen(4242, 111)], false),
        t0 + Duration::from_secs(2),
        &sink,
    );
    // Isolation is engaged…
    center.poll(
        &state(vec![frozen(4242, 111)], true),
        t0 + Duration::from_secs(4),
        &sink,
    );
    // …and lifted: one warning.
    center.poll(
        &state(vec![frozen(4242, 111)], false),
        t0 + Duration::from_secs(6),
        &sink,
    );
    let doctor = center.doctor("FAIL", 1, t0 + Duration::from_secs(8));
    center.dispatch(doctor, &sink);

    let mut lines: Vec<String> = sink.render().lines().map(str::to_string).collect();
    // Hardening wave 5: what a click on each of those balloons would open. The dump is the
    // only way a session-less runner can assert the click routing, because the balloon itself
    // needs a notification area.
    for note in center.history() {
        lines.push(format!(
            "route kind={} tab={}",
            note.kind.name(),
            tab_for(note.kind).id()
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lasting_outage_is_announced_once_and_a_short_one_never() {
        use crate::reconnect::OUTAGE_NOTICE_AFTER;
        let mut center = NotificationCenter::default();
        // A restart or an update: the amber shield is enough.
        assert!(center
            .service_unreachable(Some(Duration::from_secs(120)))
            .is_empty());
        let notes = center.service_unreachable(Some(OUTAGE_NOTICE_AFTER));
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].kind, NotificationKind::ProtectionLost);
        assert!(notes[0].body.contains("5분째"), "{}", notes[0].body);
        // Unreachable is not the same claim as unprotected.
        assert!(!notes[0].title.contains("중단"), "{}", notes[0].title);
        assert!(center
            .service_unreachable(Some(OUTAGE_NOTICE_AFTER * 4))
            .is_empty());
        // The service answered: the next outage is a new event.
        assert!(center.service_unreachable(None).is_empty());
        assert_eq!(
            center.service_unreachable(Some(OUTAGE_NOTICE_AFTER)).len(),
            1
        );
    }

    #[test]
    fn a_new_version_is_announced_once_with_its_driver_flag() {
        let mut update = blackwall_core::upgrade::AppUpdateState::idle(
            blackwall_core::upgrade::AppUpdatePolicy::Notify,
            "0.1.0",
            1_800_000_000_000,
        );
        update.phase = blackwall_core::upgrade::AppUpdatePhase::Available;
        update.available = Some(blackwall_core::upgrade::AvailableRelease {
            version: "0.2.0".to_string(),
            driver_changed: true,
            msi_size: 1,
            published_at: 0,
            notes: None,
        });
        let state = TrayState::disconnected("test").with_app_update(Some(update));
        let mut center = NotificationCenter::default();
        let now = Instant::now();

        // The service is not answering — which is exactly the moment an upgrade exists.
        let first = center.observe(&state, now);
        let balloon = first
            .iter()
            .find(|note| note.kind == NotificationKind::AppUpdateAvailable)
            .expect("an update balloon");
        assert_eq!(balloon.level, Level::Info);
        assert_eq!(balloon.title, "새 버전 0.2.0이 있습니다");
        assert!(balloon.body.contains("드라이버"), "{}", balloon.body);

        // The same release is not announced a second time.
        let again = center.observe(&state, now + Duration::from_secs(5));
        assert!(again
            .iter()
            .all(|note| note.kind != NotificationKind::AppUpdateAvailable));
        assert_eq!(
            NotificationKind::AppUpdateAvailable.name(),
            "app_update_available"
        );
        assert_eq!(
            NotificationKind::AppUpdateAvailable.target_tab(),
            TargetTab::Overview
        );
    }

    /// Serialises the tests that touch the process-wide balloon state.
    ///
    /// `LAST_SHOWN` / `PENDING_TABS` are one global pair, and almost every test here reads or
    /// writes them through `NotificationCenter::poll`. Running them in parallel lets one test's
    /// `clear_balloon_state()` land inside another's sequence — the Windows runner saw
    /// `pending_tabs()` return 0 right after a press had been queued (run 49042983728, a
    /// docs-only push, so the code was already green). The lock is taken by every test in this
    /// module; a poisoned lock is still a lock, so the guard recovers it instead of failing the
    /// next test too.
    static BALLOON_STATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn balloon_state_lock() -> std::sync::MutexGuard<'static, ()> {
        BALLOON_STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
    use blackwall_core::ipc::{FrozenProcess, StatusSnapshot};

    fn frozen(pid: u32, at: u64) -> FrozenProcess {
        FrozenProcess {
            pid,
            group_id: u64::from(pid),
            image_path: format!(r"C:\BlackWallSandbox\sim_{pid}.exe"),
            score: 125,
            frozen_at_ms: at,
            dump_path: None,
            quarantine_dir: None,
            suspended: true,
        }
    }

    fn status(frozen: Vec<FrozenProcess>, isolated: bool, protected: bool) -> StatusSnapshot {
        StatusSnapshot {
            protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
            service_version: "0.1.0".to_string(),
            protected,
            host_isolated: isolated,
            uptime_secs: 60,
            frozen_processes: frozen,
            active_alerts: 0,
            watched_directories: vec![r"C:\BlackWallSandbox".to_string()],
            captured_at_ms: 1,
            frozen_truncated: 0,
        }
    }

    fn connected(status: StatusSnapshot) -> TrayState {
        let mut state = TrayState::disconnected("test");
        state.apply_status(status);
        state
    }

    #[test]
    fn a_freeze_is_announced_once_however_often_the_tray_polls() {
        let _guard = balloon_state_lock();
        let mut center = NotificationCenter::default();
        let sink = RecordingSink::default();
        let t0 = Instant::now();
        let state = connected(status(vec![frozen(4242, 111)], false, true));

        assert_eq!(center.poll(&state, t0, &sink), 1);
        // Nine more polls: still one balloon.
        for step in 1..10 {
            assert_eq!(
                center.poll(&state, t0 + Duration::from_secs(step * 2), &sink),
                0,
                "poll {step} must not repeat the balloon"
            );
        }
        assert_eq!(sink.count(), 1);
        // Clone out of the guard: holding a `MutexGuard` across the next `poll` would deadlock
        // the sink, and a test that hangs teaches nothing.
        let note = { sink.shown.lock().expect("shown")[0].clone() };
        assert_eq!(note.kind, NotificationKind::ThreatFrozen);
        assert_eq!(note.level, Level::Error);
        assert!(note.body.contains("sim_4242.exe"), "{}", note.body);
        assert!(note.body.contains("PID 4242"));
        assert!(note.body.contains("점수 125"));

        // The same PID frozen again later is a new event, not the old one repeated.
        let mut second = state.clone();
        if let Some(status) = second.status.as_mut() {
            status.frozen_processes = vec![frozen(4242, 999)];
        }
        assert_eq!(center.poll(&second, t0 + Duration::from_secs(30), &sink), 1);
        assert_eq!(sink.count(), 2);
    }

    #[test]
    fn two_freezes_at_once_are_two_balloons() {
        let _guard = balloon_state_lock();
        let mut center = NotificationCenter::default();
        let sink = RecordingSink::default();
        let state = connected(status(vec![frozen(1, 10), frozen(2, 20)], false, true));
        assert_eq!(center.poll(&state, Instant::now(), &sink), 2);
        assert_eq!(sink.count(), 2);
    }

    #[test]
    fn isolation_and_protection_are_only_announced_when_they_change() {
        let _guard = balloon_state_lock();
        let mut center = NotificationCenter::default();
        let sink = RecordingSink::default();
        let t0 = Instant::now();

        // First poll: nothing is "cleared", whatever the state is.
        let isolated = connected(status(vec![], true, true));
        assert_eq!(center.poll(&isolated, t0, &sink), 0);

        // Lifting isolation talks once, and only once per cooldown.
        let cleared = connected(status(vec![], false, true));
        assert_eq!(center.poll(&cleared, t0 + Duration::from_secs(2), &sink), 1);
        assert_eq!(center.poll(&cleared, t0 + Duration::from_secs(4), &sink), 0);
        let note = { sink.shown.lock().expect("shown")[0].clone() };
        assert_eq!(note.kind, NotificationKind::IsolationCleared);
        assert_eq!(note.level, Level::Warning);

        // Protection off is an error, and it is not repeated on the next poll.
        let unprotected = connected(status(vec![], false, false));
        assert_eq!(
            center.poll(&unprotected, t0 + Duration::from_secs(6), &sink),
            1
        );
        assert_eq!(
            center.poll(&unprotected, t0 + Duration::from_secs(8), &sink),
            0
        );
        let notes = { sink.shown.lock().expect("shown").clone() };
        assert_eq!(notes[1].kind, NotificationKind::ProtectionLost);
        assert!(notes[1].body.contains("--doctor"));
    }

    #[test]
    fn a_failed_poll_is_not_a_state_change() {
        let _guard = balloon_state_lock();
        let mut center = NotificationCenter::default();
        let sink = RecordingSink::default();
        let t0 = Instant::now();
        assert_eq!(
            center.poll(&connected(status(vec![], true, true)), t0, &sink),
            0
        );

        // The service went away: the tray cannot know whether isolation is still on, so it
        // must not announce that it was lifted when the answer comes back.
        let mut offline = TrayState::disconnected("pipe unavailable");
        offline.status = Some(status(vec![], false, true));
        assert_eq!(center.poll(&offline, t0 + Duration::from_secs(2), &sink), 0);
        // …and the next real answer compares against the last known state, not the failed
        // poll: isolation is still on there, so nothing is "cleared".
        assert_eq!(
            center.poll(
                &connected(status(vec![], true, true)),
                t0 + Duration::from_secs(4),
                &sink
            ),
            0
        );
        assert_eq!(sink.count(), 0);
    }

    #[test]
    fn a_restarted_service_starts_with_a_clean_notification_memory() {
        let _guard = balloon_state_lock();
        // The service was restarted under the tray. The new session froze nothing, so the
        // old session's frozen identities must not silence the first incident of the new one.
        let mut center = NotificationCenter::default();
        let sink = RecordingSink::default();
        let t0 = Instant::now();
        assert_eq!(
            center.poll(
                &connected(status(vec![frozen(4242, 111)], false, true)),
                t0,
                &sink
            ),
            1
        );
        assert_eq!(sink.count(), 1);

        // A failed poll changes nothing (the tray cannot see the service).
        assert_eq!(
            center.poll(
                &TrayState::disconnected("pipe unavailable"),
                t0 + Duration::from_secs(2),
                &sink
            ),
            0
        );

        // The service is back. Before `forget_session` the same identity (PID and freeze
        // time) would be inside its cooldown and stay silent.
        center.forget_session();
        assert_eq!(
            center.poll(
                &connected(status(vec![frozen(4242, 111)], false, true)),
                t0 + Duration::from_secs(4),
                &sink
            ),
            1,
            "a new session's freeze is a new event"
        );
        assert_eq!(center.history().len(), 2);
        // The isolation/protection baselines were re-learned, so the first snapshot of the
        // new session is a baseline rather than a "protection lost" transition.
        assert_eq!(
            center.poll(
                &connected(status(vec![], true, true)),
                t0 + Duration::from_secs(6),
                &sink
            ),
            0
        );
        assert_eq!(sink.count(), 2);
        let _ = t0;
    }

    #[test]
    fn a_doctor_failure_is_rate_limited() {
        let _guard = balloon_state_lock();
        let mut center = NotificationCenter::default();
        let t0 = Instant::now();
        let first = center.doctor("FAIL", 2, t0);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].kind, NotificationKind::DoctorFailed);
        assert!(first[0].body.contains("2건"), "{}", first[0].body);

        // The next check two minutes later is still inside the cooldown.
        assert!(center
            .doctor("FAIL", 2, t0 + Duration::from_secs(120))
            .is_empty());
        // A clean run says nothing at all, and does not consume the cooldown.
        assert!(center
            .doctor("PASS", 0, t0 + Duration::from_secs(60))
            .is_empty());
        assert_eq!(
            center
                .doctor("FAIL", 1, t0 + DOCTOR_COOLDOWN + Duration::from_secs(1))
                .len(),
            1
        );
    }

    #[test]
    fn a_sink_that_cannot_show_anything_does_not_cause_a_retry_storm() {
        let _guard = balloon_state_lock();
        let mut center = NotificationCenter::default();
        let sink = RecordingSink::failing();
        let t0 = Instant::now();
        let state = connected(status(vec![frozen(7, 1)], false, true));
        assert_eq!(center.poll(&state, t0, &sink), 0, "nothing was delivered");
        // The event is remembered anyway: the next poll must not try again.
        assert_eq!(center.poll(&state, t0 + Duration::from_secs(2), &sink), 0);
        assert_eq!(center.history().len(), 1, "it is still part of the history");
    }

    #[test]
    fn the_history_is_bounded_and_dumps_one_line_per_note() {
        let _guard = balloon_state_lock();
        let mut center = NotificationCenter::default();
        let sink = RecordingSink::default();
        let t0 = Instant::now();
        for step in 0..300u64 {
            let state = connected(status(vec![frozen(step as u32 + 1, step)], false, true));
            center.poll(&state, t0, &sink);
        }
        assert_eq!(sink.count(), 300);
        assert!(center.sent.len() <= MAX_REMEMBERED, "{}", center.sent.len());

        let line = Notification::new(
            NotificationKind::ThreatFrozen,
            Level::Error,
            "t\nitle",
            "b\nody",
        )
        .render_line();
        assert_eq!(
            line,
            "note kind=threat_frozen level=error title=t itle body=b ody"
        );
        assert!(!describe_history(&NotificationCenter::default()).contains("note kind"));
        assert!(describe_history(&center).starts_with("note kind=threat_frozen"));
    }

    #[test]
    fn long_texts_are_trimmed_to_what_the_shell_shows() {
        let _guard = balloon_state_lock();
        let note = Notification::new(
            NotificationKind::DoctorFailed,
            Level::Error,
            "가".repeat(100),
            "나".repeat(400),
        );
        assert_eq!(note.title.chars().count(), 63);
        assert_eq!(note.body.chars().count(), 255);
        assert!(note.title.ends_with('…'));
    }

    #[test]
    fn the_kind_names_are_stable() {
        let _guard = balloon_state_lock();
        assert_eq!(NotificationKind::ThreatFrozen.name(), "threat_frozen");
        assert_eq!(
            NotificationKind::IsolationCleared.name(),
            "isolation_cleared"
        );
        assert_eq!(NotificationKind::ProtectionLost.name(), "protection_lost");
        assert_eq!(NotificationKind::DoctorFailed.name(), "doctor_failed");
        assert_eq!(Level::Info.name(), "info");
        assert_eq!(Level::Warning.name(), "warning");
        assert_eq!(Level::Error.name(), "error");
        assert_eq!(DEFAULT_COOLDOWN, Duration::from_secs(300));
        assert_eq!(DOCTOR_COOLDOWN, Duration::from_secs(1_800));
    }

    #[test]
    fn the_scripted_sequence_is_three_notes_and_no_repeats() {
        let _guard = balloon_state_lock();
        let lines = selftest_lines();
        let notes: Vec<&String> = lines
            .iter()
            .filter(|line| line.starts_with("note kind="))
            .collect();
        assert_eq!(notes.len(), 3, "{lines:?}");
        assert!(notes[0].contains("kind=threat_frozen"));
        assert!(notes[1].contains("kind=isolation_cleared"));
        assert!(notes[2].contains("kind=doctor_failed"));
        // One `route` line per balloon: what a click would open. This is what the Windows
        // smoke test asserts, because the balloon itself needs a notification area.
        let routes: Vec<&String> = lines
            .iter()
            .filter(|line| line.starts_with("route kind="))
            .collect();
        assert_eq!(routes.len(), 3, "{lines:?}");
        assert!(routes[0].ends_with("tab=overview"), "{}", routes[0]);
        assert!(routes[1].ends_with("tab=overview"), "{}", routes[1]);
        assert!(routes[2].ends_with("tab=doctor"), "{}", routes[2]);
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 5: balloon click routing (`NIN_BALLOONUSERCLICK`)
    // -----------------------------------------------------------------------------------

    #[test]
    fn every_balloon_kind_opens_the_tab_that_can_act_on_it() {
        let _guard = balloon_state_lock();
        // A freeze is announced with "[오탐: 재개] 또는 [프로세스 종료]" — those buttons are on
        // the overview tab, so that is where a click must land.
        assert_eq!(tab_for(NotificationKind::ThreatFrozen), TargetTab::Overview);
        assert_eq!(
            tab_for(NotificationKind::IsolationCleared),
            TargetTab::Overview,
            "the host-isolation toggle lives on the overview tab"
        );
        assert_eq!(tab_for(NotificationKind::ProtectionLost), TargetTab::Doctor);
        assert_eq!(tab_for(NotificationKind::DoctorFailed), TargetTab::Doctor);
        assert_eq!(TargetTab::Overview.id(), "overview");
        assert_eq!(TargetTab::Recover.id(), "recover");
        assert_eq!(TargetTab::Doctor.id(), "doctor");
    }

    #[test]
    fn the_shell_events_are_classified_without_a_notification_area() {
        let _guard = balloon_state_lock();
        assert_eq!(classify_event(NIN_BALLOONSHOW), Some(BalloonEvent::Shown));
        assert_eq!(classify_event(NIN_BALLOONHIDE), Some(BalloonEvent::Hidden));
        assert_eq!(
            classify_event(NIN_BALLOONTIMEOUT),
            Some(BalloonEvent::TimedOut)
        );
        assert_eq!(
            classify_event(NIN_BALLOONUSERCLICK),
            Some(BalloonEvent::Clicked)
        );
        assert_eq!(classify_event(0x0400), None);
        assert_eq!(classify_event(0), None);
    }

    #[test]
    fn the_click_word_is_read_in_every_layout_the_shell_uses() {
        let _guard = balloon_state_lock();
        // Version 4: icon id in the low word, event in the high word.
        let v4 = (NIN_BALLOONUSERCLICK as i64) << 16 | 0x0001;
        assert_eq!(event_in_word(v4), Some(BalloonEvent::Clicked));
        // Legacy: the whole message in `lParam`.
        assert_eq!(
            event_in_word(NIN_BALLOONUSERCLICK as i64),
            Some(BalloonEvent::Clicked)
        );
        // A timeout on a version-4 icon is not a click: nothing opens.
        let timeout = (NIN_BALLOONTIMEOUT as i64) << 16 | 0x0001;
        assert_eq!(event_in_word(timeout), Some(BalloonEvent::TimedOut));
        // An unrelated message (the icon's id only) is not a balloon event.
        assert_eq!(event_in_word(0x0001), None);
    }

    #[test]
    fn a_click_queues_the_tab_of_the_balloon_on_screen() {
        let _guard = balloon_state_lock();
        clear_balloon_state();
        // No balloon has been shown: a click cannot mean anything yet.
        assert_eq!(on_balloon_event(BalloonEvent::Clicked), None);
        assert_eq!(pending_tabs(), 0);

        remember_shown(NotificationKind::DoctorFailed);
        assert_eq!(last_shown(), Some(NotificationKind::DoctorFailed));
        assert_eq!(
            on_balloon_event(BalloonEvent::Clicked),
            Some(TargetTab::Doctor)
        );
        assert_eq!(pending_tabs(), 1);
        // The shell repeats the message for one press; the queue keeps one entry.
        assert_eq!(
            on_balloon_event(BalloonEvent::Clicked),
            Some(TargetTab::Doctor)
        );
        assert_eq!(pending_tabs(), 1, "one press, one window");

        assert_eq!(take_pending_tab(), Some(TargetTab::Doctor));
        assert_eq!(take_pending_tab(), None);
        clear_balloon_state();
    }

    #[test]
    fn a_timeout_never_opens_a_window() {
        let _guard = balloon_state_lock();
        clear_balloon_state();
        remember_shown(NotificationKind::ThreatFrozen);
        assert_eq!(on_balloon_event(BalloonEvent::TimedOut), None);
        assert_eq!(on_balloon_event(BalloonEvent::Hidden), None);
        assert_eq!(on_balloon_event(BalloonEvent::Shown), None);
        assert_eq!(pending_tabs(), 0);
        clear_balloon_state();
    }

    #[test]
    fn only_a_delivered_balloon_becomes_the_click_target() {
        let _guard = balloon_state_lock();
        clear_balloon_state();
        let mut center = NotificationCenter::default();
        let refusing = RecordingSink::failing();
        let state = connected(status(vec![frozen(4242, 111)], false, true));
        // Nothing reached the screen, so nothing may be clicked.
        assert_eq!(center.poll(&state, Instant::now(), &refusing), 0);
        assert_eq!(last_shown(), None);

        // The identity was remembered even though it was never shown, so the same freeze is
        // not retried — and that is exactly why it must not become a click target either.
        assert_eq!(
            center.poll(
                &state,
                Instant::now() + Duration::from_secs(1),
                &RecordingSink::default()
            ),
            0
        );
        assert_eq!(last_shown(), None);

        // A fresh center that *does* deliver records the balloon as the click target.
        let mut delivered = NotificationCenter::default();
        let sink = RecordingSink::default();
        assert_eq!(delivered.poll(&state, Instant::now(), &sink), 1);
        assert_eq!(last_shown(), Some(NotificationKind::ThreatFrozen));
        clear_balloon_state();
    }

    #[test]
    fn a_click_and_a_newer_balloon_open_the_newer_tab() {
        let _guard = balloon_state_lock();
        clear_balloon_state();
        let mut center = NotificationCenter::default();
        let sink = RecordingSink::default();
        let t0 = Instant::now();
        center.poll(
            &connected(status(vec![frozen(1, 10)], false, true)),
            t0,
            &sink,
        );
        assert_eq!(last_shown(), Some(NotificationKind::ThreatFrozen));

        let doctor = center.doctor("FAIL", 1, t0 + Duration::from_secs(1));
        center.dispatch(doctor, &sink);
        assert_eq!(last_shown(), Some(NotificationKind::DoctorFailed));
        assert_eq!(
            on_balloon_event(BalloonEvent::Clicked),
            Some(TargetTab::Doctor),
            "the balloon on screen is the one the user clicked"
        );
        clear_balloon_state();
    }

    #[test]
    fn a_network_only_response_is_announced_as_a_block_not_a_freeze() {
        // Issue #35: the suspend failed and the WFP block landed; the balloon says so and
        // names the action that lifts the block.
        let mut blocked = frozen(22412, 10);
        blocked.suspended = false;
        let mut center = NotificationCenter::default();
        let due = center.observe(
            &connected(status(vec![blocked], false, true)),
            Instant::now(),
        );
        let threat = due
            .iter()
            .find(|note| note.kind == NotificationKind::ThreatFrozen)
            .expect("a threat balloon");
        assert_eq!(threat.title, "위협 감지 — 네트워크 차단(동결 실패)");
        assert!(
            threat
                .body
                .contains("[오탐: 격리 해제] 또는 [프로세스 종료]"),
            "{}",
            threat.body
        );
        assert!(threat.body.contains("sim_22412.exe"), "{}", threat.body);
    }
}
