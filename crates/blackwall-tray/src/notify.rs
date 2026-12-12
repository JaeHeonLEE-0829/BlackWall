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
}

impl NotificationKind {
    /// Stable name for `--print-notify` and the tests.
    pub const fn name(self) -> &'static str {
        match self {
            Self::ThreatFrozen => "threat_frozen",
            Self::IsolationCleared => "isolation_cleared",
            Self::ProtectionLost => "protection_lost",
            Self::DoctorFailed => "doctor_failed",
        }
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
            shown: Vec::new(),
        }
    }

    /// Everything dispatched so far, oldest first.
    pub fn history(&self) -> &[Notification] {
        &self.shown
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
            due.push(Notification::new(
                NotificationKind::ThreatFrozen,
                Level::Error,
                "위협 감지 — 프로세스 동결",
                format!(
                    "{} (PID {}) 점수 {} · [오탐: 재개] 또는 [프로세스 종료]를 골라 주십시오",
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

    /// Sends what is due and records it in the history.
    ///
    /// A sink that errors is counted as *not* delivered but still remembered, so a host
    /// without a notification area does not retry the same balloon on every poll.
    pub fn dispatch(&mut self, notes: Vec<Notification>, sink: &dyn Sink) -> usize {
        let mut delivered = 0;
        for note in notes {
            if sink.show(&note).is_ok() {
                delivered += 1;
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
/// private. A message-only window is the smallest thing that satisfies the API: it is never
/// painted, never in the taskbar, and costs a few hundred bytes.
#[cfg(windows)]
mod balloon {
    use std::sync::OnceLock;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_INFO, NIF_SHOWTIP, NIF_STATE, NIIF_ERROR, NIIF_INFO, NIIF_WARNING,
        NIM_ADD, NIM_MODIFY, NIS_HIDDEN, NOTIFYICONDATAW, NOTIFYICONDATAW_0,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassW, HMENU, HWND_MESSAGE,
        WINDOW_EX_STYLE, WINDOW_STYLE, WNDCLASSW,
    };

    use super::{Level, Notification, Sink};

    /// Id of the notification-only icon inside the hidden window (any non-zero value).
    const BUBBLE_ID: u32 = 0x424C_0001;

    static WINDOW: OnceLock<Option<isize>> = OnceLock::new();

    /// The window procedure: the default one, wrapped so it has the `extern "system"` ABI
    /// `WNDPROC` requires (`DefWindowProcW` is bound as a Rust fn in `windows` 0.58).
    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
    }

    /// The hidden window, created on first use.
    fn window() -> Option<HWND> {
        WINDOW
            .get_or_init(|| {
                // SAFETY: a message-only window with the default window procedure, created on
                // the caller's thread and never destroyed (the process lifetime is its
                // lifetime, and the tray's own loop pumps its messages).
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
                        WINDOW_EX_STYLE(0),
                        PCWSTR(class.as_ptr()),
                        PCWSTR(class.as_ptr()),
                        WINDOW_STYLE(0),
                        0,
                        0,
                        0,
                        0,
                        HWND_MESSAGE,
                        HMENU::default(),
                        instance,
                        None,
                    )
                    .ok()?;
                    // Register the notification-only icon: hidden in the overflow area, but
                    // still able to show a balloon.
                    let data = NOTIFYICONDATAW {
                        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                        hWnd: created,
                        uID: BUBBLE_ID,
                        uFlags: NIF_STATE | NIF_SHOWTIP,
                        dwState: NIS_HIDDEN,
                        dwStateMask: NIS_HIDDEN,
                        Anonymous: NOTIFYICONDATAW_0 { uVersion: 4 },
                        ..Default::default()
                    };
                    if !Shell_NotifyIconW(NIM_ADD, &data).as_bool() {
                        let _ = DestroyWindow(created);
                        return None;
                    }
                    Some(created.0 as isize)
                }
            })
            .map(|raw| HWND(raw as *mut core::ffi::c_void))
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
        let Some(hwnd) = window() else {
            return Err("no notification window (the shell refused the icon)".to_string());
        };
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
            Anonymous: NOTIFYICONDATAW_0 { uVersion: 4 },
            ..Default::default()
        };
        // SAFETY: the handle comes from a window this process created and the struct is
        // fully initialised on the stack.
        if unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) }.as_bool() {
            Ok(())
        } else {
            Err("Shell_NotifyIconW(NIM_MODIFY) failed".to_string())
        }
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

#[cfg(windows)]
pub use balloon::BalloonSink;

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
    sink.render().lines().map(str::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_core::ipc::{FrozenProcess, StatusSnapshot};

    fn frozen(pid: u32, at: u64) -> FrozenProcess {
        FrozenProcess {
            pid,
            group_id: u64::from(pid),
            image_path: format!(r"C:\BlackWallSandbox\sim_{pid}.exe"),
            score: 125,
            frozen_at_ms: at,
            dump_path: None,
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
        }
    }

    fn connected(status: StatusSnapshot) -> TrayState {
        let mut state = TrayState::disconnected("test");
        state.apply_status(status);
        state
    }

    #[test]
    fn a_freeze_is_announced_once_however_often_the_tray_polls() {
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
        let mut center = NotificationCenter::default();
        let sink = RecordingSink::default();
        let state = connected(status(vec![frozen(1, 10), frozen(2, 20)], false, true));
        assert_eq!(center.poll(&state, Instant::now(), &sink), 2);
        assert_eq!(sink.count(), 2);
    }

    #[test]
    fn isolation_and_protection_are_only_announced_when_they_change() {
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
    fn a_doctor_failure_is_rate_limited() {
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
        let lines = selftest_lines();
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].contains("kind=threat_frozen"));
        assert!(lines[1].contains("kind=isolation_cleared"));
        assert!(lines[2].contains("kind=doctor_failed"));
    }
}
