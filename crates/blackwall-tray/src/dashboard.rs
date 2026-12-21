//! On-demand dashboard — the three screens that show what BlackWall is doing.
//!
//! ## Why it is not a window that always exists
//!
//! The tray's idle budget is `< 7 MB` Working Set (TDD 0, KH-003). An `egui` context with a
//! GPU backend, a font atlas and a render target costs tens of megabytes, so the dashboard is
//! created when the user picks `[보호 상태 열기]` and lives in a **child process**
//! (`blackwall-tray --dashboard`, started by [`spawn_child`]). Dropping every `eframe`/`glow`
//! resource in-process was not enough: the OpenGL driver keeps ~110 MB committed for the life
//! of the process, so only the child's exit returns it to the OS (#27).
//!
//! ## The three tabs
//!
//! | tab | source of truth | what it is for |
//! | :--- | :--- | :--- |
//! | `보호 상태 · 위협 대응` | `StatusSnapshot` + `incident.json` + `--doctor --json` | is the host protected, what was frozen, what do I do now |
//! | `추출 키 복구 위저드` | `blackwall-svc --recover … --json` | which `.locked` file can this extracted AES key open |
//! | `자가진단 (--doctor)` | `blackwall-svc --doctor … --json` | are the seven components healthy, repair them |
//!
//! ## Layering (the rule that keeps CI honest)
//!
//! ```text
//! TrayState ─┐
//! incident.json ─┼─ built once a second ─▶ DashboardView / RecoverView / DoctorView
//! doctor JSON ─┘                              │
//!                                             ├─ render_text()  → `--print-dashboard`
//!                                             │                     `--print-recover`
//!                                             │                     `--print-doctor`
//!                                             └─ draw()          ← #[cfg(windows)] egui
//! ```
//!
//! Every label, badge rule, enable rule and action mapping lives in these view models, so the
//! whole layout is asserted on Linux and in the Windows smoke test without a window (KH-028).
//! `draw()` only paints what the model already decided.
//!
//! Nothing in this file terminates a process or writes a file by itself: the buttons send
//! the same authorized IPC actions the tray menu does, and the recovery/doctor tabs run
//! `blackwall-svc` as the *user*, never as a privileged helper.

// The view model, the text renderer and the action mapping are used by the headless dumps on
// every platform, but several helpers (the font lookup, `open`, the button-to-action lookup)
// are only reachable from the Windows `egui` layer.
#![cfg_attr(not(windows), allow(dead_code))]

pub mod console;
pub mod doctor;
pub mod hint;
pub mod incident;
pub mod logo;
pub mod overview;
pub mod recover;
pub mod run;
pub mod update;

use std::path::{Path, PathBuf};

use blackwall_core::ipc::{StatusSnapshot, UserAction};

use crate::model::TrayState;

pub use doctor::DoctorView;
// Re-exported for `main.rs` and the window: on Linux the module-level `dead_code` allowance
// covers the items themselves, but a re-export that only the Windows path uses still trips
// `unused_imports`.
#[allow(unused_imports)]
pub use overview::{build_view_with, DashboardInputs, DashboardView};
pub use recover::RecoverView;

/// Window title (also used by `--print-dashboard`).
pub const TITLE: &str = "BlackWall — 보호 상태 대시보드";
/// Window size on first open.
#[cfg(windows)]
pub const DEFAULT_SIZE: [f32; 2] = [880.0, 580.0];
/// How often the open dashboard refreshes its snapshot.
#[cfg(windows)]
pub const REFRESH_MS: u64 = 1_000;

/// The BlackWall cyberpunk palette (2026-12-21 redesign from the reference still): pitch
/// black `#05050A` with vertical crimson data streams (`#FF1A2D` / `#C80D1F` / `#4D040B`),
/// a neon emerald for healthy/done states and an amber for notices.
pub mod theme {
    /// Window background — pitch black (`#05050A`).
    pub const BG: (u8, u8, u8) = (5, 5, 10);
    /// Panels and the tab strip.
    pub const PANEL: (u8, u8, u8) = (11, 10, 18);
    /// Cards, rows and buttons.
    pub const CARD: (u8, u8, u8) = (18, 16, 26);
    /// Interactive accents (links, the active tab, the recovery button) — neon crimson.
    pub const ACCENT: (u8, u8, u8) = (255, 26, 45);
    /// Deep crimson — borders, fading stream tails, pressed accents (`#C80D1F`).
    pub const ACCENT_DEEP: (u8, u8, u8) = (200, 13, 31);
    /// Darkest crimson — background data-stream tails and dim rules (`#4D040B`).
    pub const ACCENT_DIM: (u8, u8, u8) = (77, 4, 11);
    /// Healthy / up to date — neon emerald (`#2EF596`).
    pub const GOOD: (u8, u8, u8) = (46, 245, 150);
    /// Needs attention.
    pub const WARN: (u8, u8, u8) = (255, 176, 32);
    /// A threat or a failure — hot red.
    pub const BAD: (u8, u8, u8) = (255, 58, 92);
    /// Primary text.
    pub const TEXT: (u8, u8, u8) = (238, 236, 246);
    /// Secondary text (labels, hints, paths).
    pub const MUTED: (u8, u8, u8) = (138, 132, 160);
    /// Hairline between cards — dark crimson-tinted.
    pub const LINE: (u8, u8, u8) = (46, 22, 33);
    /// The log console's phosphor green.
    pub const TERMINAL: (u8, u8, u8) = (51, 255, 102);
}

/// Colour intent of one status value, badge or button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Everything is fine.
    Good,
    /// Worth noticing (host isolated, optional component absent).
    Warn,
    /// A threat was detected, or a check failed.
    Bad,
    /// Plain information.
    Neutral,
    /// Interactive accent (the recovery wizard, the active tab).
    Accent,
}

impl Tone {
    /// Stable name used by `--print-dashboard` and tests.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Warn => "warn",
            Self::Bad => "bad",
            Self::Neutral => "neutral",
            Self::Accent => "accent",
        }
    }

    /// Palette entry for this intent.
    pub const fn rgb(self) -> (u8, u8, u8) {
        match self {
            Self::Good => theme::GOOD,
            Self::Warn => theme::WARN,
            Self::Bad => theme::BAD,
            Self::Neutral => theme::MUTED,
            Self::Accent => theme::ACCENT,
        }
    }
}

/// A short status pill (`PASS`, `정상`, `최신`, `격리 대기`, …).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Badge {
    /// Text inside the pill.
    pub text: String,
    /// Colour intent.
    pub tone: Tone,
}

impl Badge {
    /// Builds a badge.
    pub fn new(text: impl Into<String>, tone: Tone) -> Self {
        Self {
            text: text.into(),
            tone,
        }
    }

    /// Badge for a doctor/recovery status word (`PASS` / `WARN` / `FAIL` / `VERIFIED`).
    pub fn of_status(status: &str) -> Self {
        match status {
            "PASS" | "VERIFIED" => Self::new("PASS", Tone::Good),
            "WARN" | "PROBABLE" => Self::new(status, Tone::Warn),
            "FAIL" | "UNMATCHED" => Self::new(status, Tone::Bad),
            other => Self::new(other, Tone::Neutral),
        }
    }
}

/// One of the three dashboard tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    /// Protection status and threat response.
    Overview,
    /// The extracted-key recovery wizard.
    Recover,
    /// `--doctor` self-diagnostics.
    Doctor,
}

impl Tab {
    /// Tabs in draw order.
    pub const ALL: [Tab; 3] = [Tab::Overview, Tab::Recover, Tab::Doctor];

    /// Stable id used by the headless dump.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Recover => "recover",
            Self::Doctor => "doctor",
        }
    }

    /// Label on the tab button.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Overview => "보호 상태 · 위협 대응",
            Self::Recover => "추출 키 복구 위저드",
            Self::Doctor => "자가진단 (--doctor)",
        }
    }

    /// The tab `--tab <id>` names (the same ids the headless dump prints).
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|tab| tab.id() == id)
    }

    /// The tab a balloon click asked for.
    pub fn from_target(target: crate::notify::TargetTab) -> Self {
        match target {
            crate::notify::TargetTab::Overview => Self::Overview,
            crate::notify::TargetTab::Recover => Self::Recover,
            crate::notify::TargetTab::Doctor => Self::Doctor,
        }
    }
}

/// One \"label: value\" row of the protection panel (kept from the single-tab dashboard: the
/// Windows smoke test asserts on these ids, and they are the compact form of the numbers the
/// cards show).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusRow {
    /// Row label.
    pub label: String,
    /// Row value.
    pub value: String,
    /// How to colour the value.
    pub tone: Tone,
}

/// One incident in the \"recent incidents\" list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentRow {
    /// Process ID.
    pub pid: u32,
    /// Executable file name.
    pub image: String,
    /// Score at freeze time.
    pub score: u32,
    /// Quarantine directory, when one can be derived.
    pub quarantine: Option<String>,
    /// Dump file, when one was written.
    pub dump_path: Option<String>,
    /// Freeze time in Unix epoch milliseconds.
    pub frozen_at_ms: u64,
    /// `false` when the suspend failed and the WFP block is the only containment (issue #35).
    pub suspended: bool,
}

impl IncidentRow {
    /// Quarantine directory of this incident, when the snapshot tells us one.
    pub fn quarantine_dir(&self) -> Option<String> {
        self.quarantine.clone().or_else(|| {
            incident::quarantine_dir_of(self.dump_path.as_deref())
                .map(|path| path.display().to_string())
        })
    }
}

/// A button the user can press.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionButton {
    /// Stable id (asserted by the smoke test).
    pub id: String,
    /// Human label.
    pub label: String,
    /// Whether the button can be pressed.
    pub enabled: bool,
    /// What pressing it does.
    pub action: DashboardAction,
    /// Button colour intent.
    pub tone: Tone,
}

impl ActionButton {
    /// Builds a button.
    pub fn new(
        id: impl Into<String>,
        label: impl Into<String>,
        enabled: bool,
        action: DashboardAction,
        tone: Tone,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            enabled,
            action,
            tone,
        }
    }
}

/// What a dashboard button means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DashboardAction {
    /// \"False positive: resume\" — resume, unblock and allowlist.
    Resume {
        /// Target process.
        pid: u32,
    },
    /// Terminate the frozen process (explicit user decision).
    Terminate {
        /// Target process.
        pid: u32,
    },
    /// Drop one allowlisted path's approval (`blackwall-svc --allowlist-remove`).
    ///
    /// The overview tab offers this next to a `allowlist_hash_mismatch` freeze, because the
    /// banner's other branch ("do not resume this, keep a record") used to end in a command line
    /// the user had to type by hand, with administrator rights (hardening wave 14).
    RemoveFromAllowlist {
        /// The path the user approved, as `incident.json` recorded it.
        image: String,
    },
    /// Host-wide isolation toggle.
    SetHostIsolation {
        /// `true` to isolate.
        isolate: bool,
    },
    /// Switch to the recovery wizard with this incident folder pre-selected.
    OpenRecover {
        /// Quarantine folder of the incident, when known.
        incident: Option<String>,
    },
    /// Run the recovery dry run (nothing is written).
    RecoverDryRun,
    /// Write the ticked, verified files.
    RecoverApply,
    /// Stop the running batch (`[복구 중단]`).
    RecoverStop,
    /// Continue the work a stopped batch left (`[이어서 복구 (--resume)]` button).
    RecoverResume,
    /// Re-run `--doctor --no-repair`.
    DoctorRescan,
    /// Re-run `--doctor` with the repairs enabled.
    DoctorRepair,
    /// Save the last `--doctor --json` document to a file.
    DoctorExport,
    /// Build a support bundle (`--support-bundle`) the user can send to a support engineer.
    DoctorSupportBundle,
    /// Close the window (the tray keeps protecting).
    Close,
}

impl DashboardAction {
    /// Maps the button to the IPC action it sends. Only the response buttons talk to the
    /// service; every tab/tool action stays inside the dashboard process.
    pub fn to_user_action(&self) -> Option<UserAction> {
        match self {
            Self::Resume { pid } => Some(UserAction::FalsePositiveResume {
                pid: *pid,
                add_to_whitelist: true,
                note: Some("dashboard: false positive resume".to_string()),
            }),
            Self::Terminate { pid } => Some(UserAction::Terminate {
                pid: *pid,
                group_id: Some(u64::from(*pid)),
            }),
            // The removal is not an IPC action: it writes `allowlist.json` under
            // `%ProgramData%`, which needs elevation and a child process.
            Self::RemoveFromAllowlist { .. } => None,
            Self::SetHostIsolation { isolate } => Some(if *isolate {
                UserAction::HostIsolate {
                    reason: Some("dashboard: one-click host isolation".to_string()),
                }
            } else {
                UserAction::HostUnisolate
            }),
            _ => None,
        }
    }
}

/// Maps a button id back to its action (used by the smoke test and the egui layer).
pub fn action_for(button_id: &str, buttons: &[ActionButton]) -> Option<DashboardAction> {
    buttons
        .iter()
        .find(|button| button.id == button_id && button.enabled)
        .map(|button| button.action.clone())
}

/// `1h 02m 03s` style uptime.
pub fn format_duration(seconds: u64) -> String {
    let hours = seconds / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let secs = seconds % 60;
    if hours > 0 {
        format!("{hours}h {minutes:02}m {secs:02}s")
    } else if minutes > 0 {
        format!("{minutes}m {secs:02}s")
    } else {
        format!("{secs}s")
    }
}

/// Reads a fresh snapshot and stores it in `state`.
///
/// Kept as a free function so the tests can drive a snapshot (or a failure) without a pipe;
/// the window itself now reads the pipe on a worker thread ([`StatusJob`]).
#[cfg_attr(not(test), allow(dead_code))]
pub fn refresh(state: &mut TrayState, fetch: impl FnOnce() -> Result<StatusSnapshot, String>) {
    match fetch() {
        Ok(status) => state.apply_status(status),
        Err(err) => state.apply_error(err),
    }
}

/// Stable slug of a Korean label, used by the headless dump.
pub fn slug(label: &str) -> String {
    match label {
        "보호 상태" => "protection".to_string(),
        "동결된 프로세스" => "frozen".to_string(),
        "감시 폴더" => "watch_dirs".to_string(),
        "가동 시간" => "uptime".to_string(),
        "서비스 버전" => "version".to_string(),
        "호스트 격리" => "host_isolation".to_string(),
        other => other.to_ascii_lowercase().replace(' ', "_"),
    }
}

/// Renders a `key=value` line, skipping `None` values (the dumps stay diffable).
pub fn push_field(out: &mut String, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        out.push_str(&format!(" {key}={}", one_line(value)));
    }
}

/// `true` when `name` is safe to keep as a file name (export names, folder names).
pub fn file_safe(name: &str) -> String {
    name.chars()
        .map(|ch| match ch {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            other => other,
        })
        .collect()
}

/// Collapses newlines so one fact never breaks the line-oriented dump.
pub fn one_line(text: &str) -> String {
    text.replace(['\r', '\n'], " ").trim().to_string()
}

/// Location of a Korean-capable font, if one is installed.
///
/// `egui`'s bundled fonts are Latin-only, so the Korean labels (\"오탐: 재개\") would render as
/// empty boxes. Windows always ships Malgun Gothic; reading it at start-up keeps
/// `default_fonts` as the fallback and avoids embedding a multi-megabyte font in the binary.
#[cfg(windows)]
pub fn korean_font_path() -> Option<PathBuf> {
    let root = std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    korean_font_in(&root.join("Fonts"))
}

/// Korean font lookup inside `dir` (split out so it is testable on Linux).
pub fn korean_font_in(dir: &Path) -> Option<PathBuf> {
    const CANDIDATES: [&str; 3] = ["malgun.ttf", "malgunbd.ttf", "gulim.ttc"];
    CANDIDATES
        .iter()
        .map(|name| dir.join(name))
        .find(|path| path.is_file())
}

/// Command line the tray starts its dashboard child with.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn child_args(tab: Tab) -> [&'static str; 3] {
    ["--dashboard", "--tab", tab.id()]
}

/// Whether the dashboard child the tray remembers still has its window open.
///
/// A `try_wait` error counts as closed: refusing to ever open the dashboard again would be
/// worse than a rare second window.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn still_open(waited: &std::io::Result<Option<std::process::ExitStatus>>) -> bool {
    matches!(waited, Ok(None))
}

/// Starts `blackwall-tray --dashboard --tab <id>` and returns without waiting for it.
///
/// A child process because the OpenGL driver's ~110 MB of committed memory only goes back to
/// the OS when the process that created the context exits (#27; tray budget is 5 MB).
#[cfg(windows)]
pub fn spawn_child(tab: Tab) -> Result<std::process::Child, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    /// No console window for the console-subsystem child (it would flash on every open).
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe =
        std::env::current_exe().map_err(|err| format!("cannot find this executable: {err}"))?;
    std::process::Command::new(exe)
        .args(child_args(tab))
        // Null, not inherited: a caller that captures the tray's output must not wait on a
        // window the user leaves open.
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|err| format!("cannot start the dashboard process: {err}"))
}

/// Opens the dashboard on a specific tab; returns when the user closes it.
///
/// Runs in the `--dashboard` child process, never in the tray itself (see [`spawn_child`]).
///
/// This is what a balloon click calls: the freeze balloon says "[오탐: 재개] 또는 [프로세스 종료]"
/// and those buttons are on the overview tab, so a click that opened the window on the tab the
/// user was last looking at would hide the answer to their question.
#[cfg(windows)]
fn window_icon() -> eframe::egui::IconData {
    const ICON_BYTES: &[u8] = include_bytes!("../assets/blackwall-64.rgba");
    eframe::egui::IconData {
        rgba: ICON_BYTES.to_vec(),
        width: 64,
        height: 64,
    }
}

#[cfg(windows)]
pub fn open_on(initial: TrayState, tab: Tab) -> Result<(), String> {
    let app = DashboardApp::new_on(initial, tab);
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(TITLE)
            .with_icon(window_icon())
            .with_inner_size(DEFAULT_SIZE)
            .with_min_inner_size([680.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "blackwall-dashboard",
        options,
        Box::new(move |cc| {
            configure_fonts(&cc.egui_ctx);
            apply_theme(&cc.egui_ctx);
            Ok(Box::new(app))
        }),
    )
    .map_err(|err| err.to_string())
}

/// Non-Windows builds have no windowing backend; the text dumps are the portable equivalent.
#[cfg(not(windows))]
pub fn open_on(_initial: TrayState, _tab: Tab) -> Result<(), String> {
    Err("the dashboard window is Windows-only; use --print-dashboard".to_string())
}

/// Registers the Korean font with `egui` when one is available.
#[cfg(windows)]
pub fn configure_fonts(ctx: &eframe::egui::Context) -> bool {
    use eframe::egui::{FontData, FontDefinitions, FontFamily};

    let Some(path) = korean_font_path() else {
        return false;
    };
    let Ok(bytes) = std::fs::read(&path) else {
        return false;
    };

    let mut fonts = FontDefinitions::default();
    fonts
        .font_data
        .insert("korean".to_string(), FontData::from_owned(bytes));
    if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
        family.insert(0, "korean".to_string());
    }
    if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
        family.push("korean".to_string());
    }
    ctx.set_fonts(fonts);
    true
}

/// Applies the approved dark palette to the whole context.
#[cfg(windows)]
pub fn apply_theme(ctx: &eframe::egui::Context) {
    use eframe::egui::Stroke;

    let mut visuals = eframe::egui::Visuals::dark();
    visuals.panel_fill = rgb(theme::BG);
    visuals.window_fill = rgb(theme::BG);
    visuals.faint_bg_color = rgb(theme::PANEL);
    visuals.extreme_bg_color = rgb(theme::PANEL);
    visuals.override_text_color = Some(rgb(theme::TEXT));
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, rgb(theme::LINE));
    visuals.widgets.inactive.bg_fill = rgb(theme::CARD);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, rgb(theme::TEXT));
    visuals.widgets.hovered.bg_fill = rgb(theme::LINE);
    visuals.widgets.active.bg_fill = rgb(theme::LINE);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, rgb(theme::ACCENT));
    visuals.selection.bg_fill = rgb(theme::ACCENT).gamma_multiply(0.45);
    visuals.selection.stroke = Stroke::new(1.0_f32, rgb(theme::ACCENT));
    visuals.hyperlink_color = rgb(theme::ACCENT);
    visuals.window_rounding = 10.0.into();
    for widget in [
        &mut visuals.widgets.noninteractive,
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
    ] {
        widget.rounding = 8.0.into();
    }
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = eframe::egui::vec2(10.0, 8.0);
    style.spacing.button_padding = eframe::egui::vec2(12.0, 6.0);
    style.spacing.scroll.bar_width = 6.0;
    ctx.set_style(style);
}

/// `(u8, u8, u8)` → `Color32`.
#[cfg(windows)]
pub fn rgb(color: (u8, u8, u8)) -> eframe::egui::Color32 {
    eframe::egui::Color32::from_rgb(color.0, color.1, color.2)
}

/// Blends two palette entries (`t = 0` → `a`, `t = 1` → `b`).
#[cfg(windows)]
pub fn mix(a: (u8, u8, u8), b: (u8, u8, u8), t: f32) -> eframe::egui::Color32 {
    let t = t.clamp(0.0, 1.0);
    let blend = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t) as u8;
    eframe::egui::Color32::from_rgb(blend(a.0, b.0), blend(a.1, b.1), blend(a.2, b.2))
}

/// Paints the cyberpunk backdrop: vertical crimson data streams rising on pitch black, denser
/// and brighter toward the right edge (the reference's "Blackwall" of red vertical lines) and
/// barely there on the left. Each stream breathes at its own phase so the 250 ms refresh loop
/// gives it a slow glitch shimmer without a 60 Hz repaint.
#[cfg(windows)]
pub fn paint_data_streams(
    ui: &eframe::egui::Ui,
    rect: eframe::egui::Rect,
    time: f32,
    strength: f32,
) {
    use eframe::egui::{pos2, Shape, Stroke};

    if rect.width() <= 0.0 || rect.height() <= 0.0 || strength <= 0.0 {
        return;
    }
    let painter = ui.painter();
    let count = 52usize;
    let width = rect.width();
    for i in 0..count {
        // Deterministic placement: the pattern is the same every frame.
        let seed = (i as f32 * 12.9898).sin() * 43_758.547;
        let frac = seed - seed.floor();
        let x = rect.left() + frac * width;
        let edge = ((x - rect.left()) / width).clamp(0.0, 1.0);
        // Black on the left, a crimson wall on the right.
        let side = 0.05 + 0.95 * edge * edge;
        let breathe = ((time * 0.55 + i as f32 * 0.37).sin() * 0.5 + 0.5).powi(3);
        let alpha = (strength * side * (0.18 + 0.82 * breathe)).clamp(0.0, 1.0);
        if alpha < 0.008 {
            continue;
        }
        let length = rect.height() * (0.35 + 0.65 * frac);
        let top = rect.bottom() - length;
        let tone = mix(
            theme::ACCENT_DIM,
            theme::ACCENT,
            (edge * (0.35 + 0.65 * breathe)).min(1.0),
        );
        let thickness: f32 = if i % 6 == 0 { 1.8 } else { 1.0 };
        painter.add(Shape::line_segment(
            [pos2(x, top), pos2(x, rect.bottom())],
            Stroke::new(thickness, tone.gamma_multiply(alpha)),
        ));
        // A short brighter glitch dash near the bottom of every few streams.
        if i % 7 == 0 {
            let dash_top = rect.bottom() - length * 0.42;
            painter.add(Shape::line_segment(
                [pos2(x, dash_top), pos2(x, dash_top + length * 0.18)],
                Stroke::new(thickness + 0.6, tone.gamma_multiply((alpha * 1.6).min(1.0))),
            ));
        }
    }
}

// ---------------------------------------------------------------------------------------
// The window
// ---------------------------------------------------------------------------------------

/// A background status read (the pipe can take over a second to answer when the service is
/// down, so it never runs on the frame thread).
#[cfg(windows)]
struct StatusJob {
    rx: std::sync::mpsc::Receiver<Result<blackwall_core::ipc::StatusSnapshot, String>>,
}

#[cfg(windows)]
impl StatusJob {
    fn spawn(
        work: impl FnOnce() -> Result<blackwall_core::ipc::StatusSnapshot, String> + Send + 'static,
    ) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        Self { rx }
    }

    fn poll(&self) -> Option<Result<blackwall_core::ipc::StatusSnapshot, String>> {
        match self.rx.try_recv() {
            Ok(result) => Some(result),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(Err(
                "상태 조회 스레드가 예기치 않게 종료되었습니다".to_string(),
            )),
        }
    }
}

/// A background job the window is waiting for (`--recover`, `--doctor`).
///
/// Both tools are child processes that can take seconds on a real quarantine folder, so they
/// run on a worker thread and the frame loop polls the channel. The window never blocks.
#[cfg(windows)]
struct Job {
    rx: std::sync::mpsc::Receiver<Result<serde_json::Value, String>>,
    started: std::time::Instant,
    /// Resume checkpoint to read while the child runs (the apply pass only).
    checkpoint: Option<std::path::PathBuf>,
    /// When the checkpoint was last read, so a frame loop at 60 Hz does four reads a second
    /// instead of sixty.
    last_progress_read: std::time::Instant,
    /// Shared with the worker thread: "the user asked this run to stop".
    guard: run::RunGuard,
    /// `true` once `[복구 중단]` was pressed for this run.
    stop_requested: bool,
}

#[cfg(windows)]
impl Job {
    fn spawn(work: impl FnOnce() -> Result<serde_json::Value, String> + Send + 'static) -> Self {
        Self::spawn_with_checkpoint(work, None, run::RunGuard::new())
    }

    fn spawn_with_checkpoint(
        work: impl FnOnce() -> Result<serde_json::Value, String> + Send + 'static,
        checkpoint: Option<std::path::PathBuf>,
        guard: run::RunGuard,
    ) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        Self {
            rx,
            started: std::time::Instant::now(),
            checkpoint,
            last_progress_read: std::time::Instant::now(),
            guard,
            stop_requested: false,
        }
    }

    /// `[복구 중단]`: the stop file is already on disk; this also arms the kill fallback.
    fn request_stop(&mut self, stop_file: Option<std::path::PathBuf>) {
        self.stop_requested = true;
        self.guard.request_stop(stop_file);
    }

    /// `true` when a stop was requested for this run (delivered or killed, either way).
    fn stop_requested(&self) -> bool {
        self.stop_requested
    }

    /// Reads the checkpoint right now, ignoring the 250 ms throttle.
    ///
    /// Used after a stop: the numbers on screen must be the ones the interrupted batch left
    /// behind, not the ones from a second ago.
    fn read_checkpoint_now(&self) -> Option<serde_json::Value> {
        let path = self.checkpoint.as_ref()?;
        crate::dashboard::recover::RecoverView::read_checkpoint(path)
    }

    /// The child's checkpoint, at most every 250 ms.
    ///
    /// The file is a few kilobytes in the app's own output folder (never on a network share:
    /// the wizard's default output is `%LOCALAPPDATA%\BlackWall`), and it is written
    /// atomically after every file, so a read either sees a whole checkpoint or none.
    fn poll_checkpoint(&mut self) -> Option<serde_json::Value> {
        let path = self.checkpoint.as_ref()?;
        if self.last_progress_read.elapsed() < std::time::Duration::from_millis(250) {
            return None;
        }
        self.last_progress_read = std::time::Instant::now();
        crate::dashboard::recover::RecoverView::read_checkpoint(path)
    }

    /// `Some(result)` once the worker finished.
    fn poll(&self) -> Option<Result<serde_json::Value, String>> {
        match self.rx.try_recv() {
            Ok(result) => Some(result),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                Some(Err("작업이 예기치 않게 중단되었습니다".to_string()))
            }
        }
    }

    fn elapsed_label(&self) -> String {
        format!("{:.1}s", self.started.elapsed().as_secs_f32())
    }
}

/// The `--doctor` worker: same shape as [`Job`], but its answer is a [`run::DoctorOutcome`].
///
/// A doctor run can end **without a document** and still be fine (a declined UAC prompt, a
/// repair still running after the bounded wait), so its channel carries a three-way outcome
/// rather than `Result<Value, String>` (hardening wave 13).
#[cfg(windows)]
struct DoctorJob {
    rx: std::sync::mpsc::Receiver<run::DoctorOutcome>,
    started: std::time::Instant,
}

#[cfg(windows)]
impl DoctorJob {
    fn spawn(work: impl FnOnce() -> run::DoctorOutcome + Send + 'static) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        Self {
            rx,
            started: std::time::Instant::now(),
        }
    }

    fn poll(&self) -> Option<run::DoctorOutcome> {
        match self.rx.try_recv() {
            Ok(result) => Some(result),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(run::DoctorOutcome::Failed(
                "자가진단 작업이 예기치 않게 중단되었습니다".to_string(),
            )),
        }
    }

    fn elapsed_label(&self) -> String {
        format!("{:.1}s", self.started.elapsed().as_secs_f32())
    }
}

/// The `[허용 목록에서 제거]` worker: same shape as [`DoctorJob`], but its answer is a
/// [`run::AllowlistOutcome`].
///
/// Kept apart from [`Job`] because its payload is not a document and its failure modes are not
/// errors: a declined UAC prompt or an already-removed path are answers the tab has to say in
/// words (hardening wave 14).
#[cfg(windows)]
struct AllowlistJob {
    rx: std::sync::mpsc::Receiver<run::AllowlistOutcome>,
    image: String,
}

#[cfg(windows)]
impl AllowlistJob {
    fn spawn(image: String, work: impl FnOnce() -> run::AllowlistOutcome + Send + 'static) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        Self { rx, image }
    }

    fn poll(&self) -> Option<run::AllowlistOutcome> {
        match self.rx.try_recv() {
            Ok(result) => Some(result),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                Some(run::AllowlistOutcome::Failed(
                    "허용 목록 제거 작업이 예기치 않게 중단되었습니다".to_string(),
                ))
            }
        }
    }
}

/// The control-action worker (issue #36): sends `[오탐: 재개]` / `[격리 해제]` / `[프로세스 종료]` /
/// `[호스트 전체 격리·해제]` the way the caller's token allows.
///
/// An elevated tray sends the IPC action directly; a standard-user tray asks the shell for an
/// elevated `blackwall-tray --action … --out <file>` child, which means a UAC prompt and a
/// wait. That cannot run on the frame thread, so it runs here and the frame loop polls the
/// channel — the same shape as [`AllowlistJob`].
struct ActionJob {
    rx: std::sync::mpsc::Receiver<crate::elevate::ActionOutcome>,
}

#[cfg(windows)]
impl ActionJob {
    fn spawn(work: impl FnOnce() -> crate::elevate::ActionOutcome + Send + 'static) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        Self { rx }
    }

    fn poll(&self) -> Option<crate::elevate::ActionOutcome> {
        match self.rx.try_recv() {
            Ok(result) => Some(result),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                Some(crate::elevate::ActionOutcome::Failed(
                    "조치 작업이 예기치 않게 중단되었습니다".to_string(),
                ))
            }
        }
    }
}

/// The one-click update worker: runs the elevated `--app-update-check --app-update-apply`
/// and returns its [`update::UpdateOutcome`].
///
/// Same shape as [`DoctorJob`]: a child process (through UAC) that can take half a minute, so
/// it runs on a worker thread and the frame loop polls the channel. While it runs the window
/// also reads `app_update.json` (throttled) for live progress.
#[cfg(windows)]
struct UpdateJob {
    rx: std::sync::mpsc::Receiver<update::UpdateOutcome>,
    started: std::time::Instant,
    last_state_read: std::time::Instant,
    /// `(checked_at_ms, phase)` of `app_update.json` when the job started, so a write from
    /// this run can be told apart from the state that was already there.
    start_key: Option<(u64, blackwall_core::upgrade::AppUpdatePhase)>,
}

#[cfg(windows)]
impl UpdateJob {
    fn spawn(
        work: impl FnOnce() -> update::UpdateOutcome + Send + 'static,
        start_key: Option<(u64, blackwall_core::upgrade::AppUpdatePhase)>,
    ) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        Self {
            rx,
            started: std::time::Instant::now(),
            last_state_read: std::time::Instant::now(),
            start_key,
        }
    }

    fn poll(&self) -> Option<update::UpdateOutcome> {
        match self.rx.try_recv() {
            Ok(outcome) => Some(outcome),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                Some(update::UpdateOutcome::LaunchFailed(
                    "업데이트 작업이 예기치 않게 중단되었습니다".to_string(),
                ))
            }
        }
    }

    fn elapsed_label(&self) -> String {
        format!("{:.1}s", self.started.elapsed().as_secs_f32())
    }
}

#[cfg(windows)]
struct DashboardApp {
    tab: Tab,
    state: TrayState,
    overview: DashboardView,
    recover: RecoverView,
    doctor: DoctorView,
    incident: Option<incident::IncidentSummary>,
    incident_key: Option<(u32, u64)>,
    doctor_job: Option<DoctorJob>,
    bundle_job: Option<Job>,
    recover_job: Option<Job>,
    allowlist_job: Option<AllowlistJob>,
    action_job: Option<ActionJob>,
    status_job: Option<StatusJob>,
    update_job: Option<UpdateJob>,
    update_state: update::UpdateState,
    update_anim: update::UpdateAnim,
    update_file_key: Option<(u64, blackwall_core::upgrade::AppUpdatePhase)>,
    last_refresh: std::time::Instant,
    last_action: Option<String>,
    footer: Option<String>,
    /// Rate limiter for the balloon a failed `--doctor` earns.
    notifier: crate::notify::NotificationCenter,
    /// The log console, while it replaces the tab body.
    console: Option<console::ConsoleView>,
    /// The unacknowledged alert behind the header's `!`.
    alert: Option<crate::alert::Alert>,
    /// When the `!` was pressed (the story card animates from here).
    story_opened: Option<std::time::Instant>,
}

#[cfg(windows)]
impl DashboardApp {
    /// Builds the window on `tab` (wave 5: a balloon click opens its own tab).
    fn new_on(state: TrayState, tab: Tab) -> Self {
        let recover = RecoverView::new();
        let doctor = DoctorView::new();
        let incident = incident::for_state(&state);
        let incident_key = state
            .recent_freeze()
            .map(|process| (process.pid, process.frozen_at_ms));
        let overview = build_view_with(
            &state,
            &DashboardInputs {
                incident: incident.as_ref(),
                doctor: Some(&doctor),
                recover: Some(&recover),
            },
        );
        let update_state = update::from_app_update(state.app_update.as_ref());
        let update_file_key = state
            .app_update
            .as_ref()
            .map(|state| (state.checked_at_ms, state.phase));
        let mut app = Self {
            tab,
            state,
            overview,
            recover,
            doctor,
            incident,
            incident_key,
            doctor_job: None,
            bundle_job: None,
            recover_job: None,
            allowlist_job: None,
            action_job: None,
            status_job: None,
            update_job: None,
            update_state,
            update_anim: update::UpdateAnim::default(),
            update_file_key,
            last_refresh: std::time::Instant::now(),
            last_action: None,
            footer: None,
            notifier: crate::notify::NotificationCenter::new(crate::notify::DOCTOR_COOLDOWN),
            console: None,
            alert: crate::alert::load_from(&crate::alert::path()),
            story_opened: None,
        };
        // The cards on the first tab are doctor facts, so the window asks for them once on
        // open. Until the answer arrives the cards say `확인 필요`.
        app.start_doctor(false);
        app
    }

    fn rebuild(&mut self) {
        self.state.last_result = self.last_action.clone();
        self.overview = build_view_with(
            &self.state,
            &DashboardInputs {
                incident: self.incident.as_ref(),
                doctor: Some(&self.doctor),
                recover: Some(&self.recover),
            },
        );
        // The live machine (a running job, a declined prompt) outranks the state file alone.
        self.overview.update =
            update::button_for(&self.update_state, &update::current_version(&self.state));
    }

    /// Asks for a fresh status snapshot **without blocking the frame**.
    ///
    /// Reading the pipe on the UI thread used to freeze the window for over a second every
    /// time the service was stopped or restarting (12 connect attempts × 3 reads × 125 ms),
    /// which is exactly when the user is looking at the window to find out what is wrong.
    /// The read now happens on a worker thread; the frame keeps drawing and picks the answer
    /// up in [`Self::poll_status`].
    fn refresh(&mut self) {
        if self.status_job.is_none() {
            self.status_job = Some(StatusJob::spawn(crate::fetch_status));
        }
        self.last_refresh = std::time::Instant::now();
    }

    /// Folds a finished status read into the window state.
    fn poll_status(&mut self) {
        let Some(job) = &self.status_job else {
            return;
        };
        let Some(result) = job.poll() else {
            return;
        };
        self.status_job = None;
        match result {
            Ok(status) => self.state.apply_status(status),
            Err(error) => self.state.apply_error(error),
        }
        let key = self
            .state
            .recent_freeze()
            .map(|process| (process.pid, process.frozen_at_ms));
        if key != self.incident_key {
            self.incident = incident::for_state(&self.state);
            self.incident_key = key;
        }
        self.rebuild();
    }

    /// Runs `--doctor` (optionally with the repairs) on a worker thread.
    ///
    /// A repair from a standard-user tray goes through UAC (`ShellExecuteExW runas`) and the
    /// answer comes back from a file, so the worker returns a [`run::DoctorOutcome`] rather
    /// than a bare document: a declined prompt is a notice, not a failure (hardening wave 13).
    fn start_doctor(&mut self, repair: bool) {
        if self.doctor_job.is_some() {
            return;
        }
        self.doctor.set_repair_pending(repair);
        self.doctor.set_notice(None);
        let program = run::svc_program();
        let elevated = crate::elevate::is_elevated();
        let out_dir = crate::paths::temp_dir();
        let stamp = crate::elevate::now_ms();
        self.footer = Some(if repair {
            if elevated {
                "손상 파일 자동 복구를 실행하는 중… (관리자 권한)".to_string()
            } else {
                "손상 파일 자동 복구를 실행하는 중… (관리자 권한 승인 창이 뜨면 [예]를 눌러 주십시오)"
                    .to_string()
            }
        } else {
            "자가진단을 실행하는 중…".to_string()
        });
        self.doctor_job = Some(DoctorJob::spawn(move || {
            run::doctor_outcome(
                &run::ProcessRunner,
                &run::ShellLauncher,
                &program,
                repair,
                elevated,
                &out_dir,
                stamp,
            )
        }));
    }

    /// Sends one control action from the response buttons on a worker thread (issue #36).
    ///
    /// Before this, the button called the IPC pipe synchronously in this (usually standard-user)
    /// process, and the service refused it with `elevation_required` — no UAC prompt, no way to
    /// lift a false-positive block from the window. Now an elevated tray sends the action
    /// directly, and a standard user gets the elevated one-shot child
    /// (`elevate::action_plan`). A declined prompt or a wait that ran out is a sentence in the
    /// footer, not a failure dialog.
    fn start_action(&mut self, action: UserAction) {
        if self.action_job.is_some() {
            return;
        }
        let program = run::tray_program();
        let elevated = crate::elevate::is_elevated();
        let out_dir = crate::paths::temp_dir();
        let stamp = crate::elevate::now_ms();
        self.footer = Some(if elevated {
            format!("{} 요청을 실행하는 중… (관리자 권한)", action.name())
        } else {
            format!(
                "{} 요청을 실행하는 중… (관리자 권한 승인 창이 뜨면 [예]를 눌러 주십시오)",
                action.name()
            )
        });
        let worker_action = action.clone();
        self.action_job = Some(ActionJob::spawn(move || {
            run::action_outcome(
                &run::ShellLauncher,
                &program,
                &worker_action,
                elevated,
                &out_dir,
                stamp,
            )
        }));
        self.rebuild();
    }

    /// Removes one stale allowlist approval on a worker thread (`[허용 목록에서 제거]`).
    ///
    /// `allowlist.json` lives under `%ProgramData%\BlackWall`, which `Users` may not write, so
    /// the command goes through UAC for a standard user (`ShellExecuteExW runas`) and runs
    /// directly when the tray already holds an elevated token. The answer comes back from a
    /// file — the elevated child has no pipe to us — and every way it can end is a sentence for
    /// the user, not an error dialog (hardening wave 14).
    fn start_allowlist_remove(&mut self, image: String) {
        if self.allowlist_job.is_some() {
            return;
        }
        let program = run::svc_program();
        let elevated = crate::elevate::is_elevated();
        let out_dir = crate::paths::temp_dir();
        let stamp = crate::elevate::now_ms();
        let name = crate::model::image_name(&image);
        self.footer = Some(if elevated {
            format!("허용 목록에서 {name} 항목을 제거하는 중… (관리자 권한)")
        } else {
            format!(
                "허용 목록에서 {name} 항목을 제거하는 중… (관리자 권한 승인 창이 뜨면 [예]를 눌러 주십시오)"
            )
        });
        let worker_image = image.clone();
        self.allowlist_job = Some(AllowlistJob::spawn(image, move || {
            run::allowlist_outcome(
                &run::ProcessRunner,
                &run::ShellLauncher,
                &program,
                &worker_image,
                elevated,
                &out_dir,
                stamp,
            )
        }));
    }

    /// Builds a support bundle on a worker thread (`[지원 번들 내보내기]`).
    ///
    /// The bundle is a child process (`blackwall-svc --support-bundle`), so it runs like every
    /// other one-shot command: off the UI thread, with the result folded in when it finishes.
    fn start_support_bundle(&mut self) {
        if self.bundle_job.is_some() {
            return;
        }
        let program = run::svc_program();
        let dir = doctor::support_bundle_dir();
        self.footer = Some("지원 번들을 만드는 중…".to_string());
        self.bundle_job = Some(Job::spawn(move || {
            run::run_support_bundle(&run::ProcessRunner, &program, &dir).map(|outcome| {
                serde_json::json!({
                    "directory": outcome.directory,
                    "redacted": outcome.redacted,
                })
            })
        }));
    }

    /// Runs the recovery wizard's dry run (or the apply pass) on a worker thread.
    fn start_recover(&mut self, apply: bool) {
        if self.recover_job.is_some() {
            return;
        }
        // A stop file left by an earlier stopped run would end this batch at its first file
        // boundary, which looks exactly like a broken wizard (KH-075).
        self.recover.clear_stop_flag();
        let Some(request) = self.recover.request(apply) else {
            self.footer = Some("사건 폴더를 먼저 지정해 주십시오.".to_string());
            return;
        };
        let program = run::svc_program();
        self.recover.mark_running(apply);
        self.footer = Some(if apply {
            "선택한 파일을 복구하는 중… ([복구 중단]으로 멈출 수 있습니다)".to_string()
        } else {
            "추출 키로 암호화 파일을 미리 확인하는 중…".to_string()
        });
        let checkpoint = request.checkpoint_path();
        let guard = run::RunGuard::new();
        let worker_guard = guard.clone();
        self.recover_job = Some(Job::spawn_with_checkpoint(
            move || {
                run::recover_json_controlled(&run::ProcessRunner, &program, &request, &worker_guard)
            },
            checkpoint,
            guard,
        ));
        self.rebuild();
    }

    /// The one-click update: runs `blackwall-svc --app-update-check --app-update-apply`
    /// elevated on a worker thread, never on the frame thread.
    fn start_update_check(&mut self) {
        if self.update_job.is_some() {
            return;
        }
        if matches!(
            self.update_state,
            update::UpdateState::Checking | update::UpdateState::Installing { .. }
        ) {
            return;
        }
        let start_key = self
            .state
            .app_update
            .as_ref()
            .map(|state| (state.checked_at_ms, state.phase));
        self.update_state = update::UpdateState::Checking;
        self.footer = Some(
            "업데이트를 확인하는 중… (관리자 권한 승인 창이 뜨면 [예]를 눌러 주십시오)".to_string(),
        );
        self.update_job = Some(UpdateJob::spawn(update::run_one_shot, start_key));
        self.rebuild();
    }

    /// Adopts a changed `app_update.json` while no update job of ours is running.
    ///
    /// Only a genuinely new write (`checked_at_ms` or phase changed) replaces the state, so
    /// a notice the user just got (a declined UAC prompt) is not wiped a second later by the
    /// old file that is still on disk.
    fn poll_update_file(&mut self) {
        if self.update_job.is_some() {
            return;
        }
        let fresh = crate::read_app_update();
        let key = fresh
            .as_ref()
            .map(|state| (state.checked_at_ms, state.phase));
        if key == self.update_file_key {
            return;
        }
        self.update_file_key = key;
        self.update_state = update::from_app_update(fresh.as_ref());
        self.state.app_update = fresh;
        self.rebuild();
    }

    /// Picks up the update worker's live progress and its final answer.
    fn poll_update(&mut self) {
        let mut progress = None;
        let mut outcome = None;
        if let Some(job) = self.update_job.as_mut() {
            // Live progress: the elevated child writes `app_update.json` when the release is
            // staged and again when the installer starts. A fresh write moves the button from
            // the spinner to green before the child exits.
            if job.last_state_read.elapsed() >= std::time::Duration::from_millis(300) {
                job.last_state_read = std::time::Instant::now();
                let start_key = job.start_key;
                if let Some(state) = crate::read_app_update() {
                    let fresh = start_key != Some((state.checked_at_ms, state.phase));
                    let interesting = matches!(
                        state.phase,
                        blackwall_core::upgrade::AppUpdatePhase::Applying
                            | blackwall_core::upgrade::AppUpdatePhase::UpToDate
                            | blackwall_core::upgrade::AppUpdatePhase::Failed
                    );
                    if fresh && interesting {
                        progress = Some(state);
                    }
                }
            }
            outcome = job.poll();
        }
        if let Some(state) = progress {
            if !matches!(self.update_state, update::UpdateState::Installing { .. }) {
                self.update_state = update::from_app_update(Some(&state));
                self.state.app_update = Some(state);
                self.rebuild();
            }
        }
        if let Some(outcome) = outcome {
            self.update_job = None;
            let current = update::current_version(&self.state);
            self.update_state = update::resolve_outcome(&current, outcome);
            let fresh = crate::read_app_update();
            self.update_file_key = fresh
                .as_ref()
                .map(|state| (state.checked_at_ms, state.phase));
            self.state.app_update = fresh;
            self.footer = Some(update::status_line(&self.update_state));
            self.rebuild();
        }
    }

    fn poll_jobs(&mut self) {
        self.poll_update();
        if let Some(job) = &self.bundle_job {
            if let Some(result) = job.poll() {
                self.bundle_job = None;
                match result {
                    Ok(document) => {
                        let directory = document
                            .get("directory")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        let redacted = document
                            .get("redacted")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0);
                        // One method folds the result into the tab, so the panel, the dump
                        // (`--print-support-bundle`) and the footer cannot disagree.
                        self.doctor.record_bundle(&directory, redacted);
                        self.footer = Some(format!(
                            "지원 번들을 만들었습니다: {directory} (비밀값 마스킹 {redacted}건)"
                        ));
                    }
                    Err(err) => self.footer = Some(format!("지원 번들 생성 실패: {err}")),
                }
            }
        }
        if let Some(job) = &self.doctor_job {
            if let Some(result) = job.poll() {
                let elapsed = job.elapsed_label();
                let repair_ran = self.doctor.repair_pending;
                let notice = match result {
                    run::DoctorOutcome::Notice(notice) => {
                        // Nothing was measured and nothing broke (a declined UAC prompt, or a
                        // repair still running): keep the last report on screen and say what
                        // happened in the notice line.
                        self.doctor.set_notice(Some(notice.clone()));
                        Some(notice)
                    }
                    run::DoctorOutcome::Failed(err) => {
                        self.doctor = DoctorView::failed(err);
                        None
                    }
                    run::DoctorOutcome::Document(document) => {
                        self.doctor = DoctorView::from_document(&document, elapsed);
                        if repair_ran {
                            self.incident = incident::for_state(&self.state);
                        }
                        None
                    }
                };
                // A failed check that protection depends on is worth a balloon even when the
                // user is looking at the window: they may close it next second and forget.
                // The center's cooldown keeps a repeated rescan from chattering. A notice
                // (no measurement at all) raises nothing.
                if notice.is_none() && self.doctor.loaded {
                    let due = self.notifier.doctor(
                        &self.doctor.overall,
                        self.doctor.failed,
                        std::time::Instant::now(),
                    );
                    if !due.is_empty() {
                        let sink = crate::notify::doctor_sink();
                        self.notifier.dispatch(due, sink.as_ref());
                    }
                }
                self.doctor_job = None;
                self.footer = Some(self.doctor.summary_line());
                self.rebuild();
            }
        }

        if let Some(job) = &self.action_job {
            if let Some(outcome) = job.poll() {
                // The sentence is the whole result (accepted / refused / declined / still
                // running / failed). The service may just have lifted a block, so ask for a
                // fresh snapshot.
                let message = outcome.message();
                self.footer = Some(message.clone());
                self.last_action = Some(message);
                self.action_job = None;
                // An accepted action may just have lifted a block, and a failure may mean the
                // pipe moved: refresh then. A declined prompt changed nothing.
                if outcome.accepted() || outcome.is_failure() {
                    self.refresh();
                }
                self.rebuild();
            }
        }

        if let Some(job) = &self.allowlist_job {
            if let Some(outcome) = job.poll() {
                // The sentence is the whole result: removed / not listed / no file / damaged /
                // declined / still running. A declined prompt is not an error, and a damaged
                // file is not a silent success — each says what is true now.
                let message = outcome.message(&job.image);
                self.footer = Some(message.clone());
                self.last_action = Some(message);
                if outcome.removed() {
                    // The allowlist changed under the running service: ask for a fresh
                    // snapshot so the numbers on screen are the new ones. (The service reads
                    // `allowlist.json` per decision, so nothing else has to be told.)
                    self.refresh();
                }
                self.allowlist_job = None;
                self.rebuild();
            }
        }

        // While the apply pass runs, its resume checkpoint is the live progress: read it on
        // this thread (it is small and local) and show it, so a folder of a thousand files
        // is not a frozen window with a spinner.
        if self.recover_job.is_some() {
            let progress = self
                .recover_job
                .as_mut()
                .and_then(|job| job.poll_checkpoint());
            if let Some(document) = progress {
                self.recover.apply_progress_document(&document);
                self.footer = Some(self.recover.summary_line());
                self.rebuild();
            }
        }

        if let Some(job) = &self.recover_job {
            if let Some(result) = job.poll() {
                let elapsed = job.elapsed_label();
                let applied = self.recover.applying;
                let stopped_by_user = job.stop_requested();
                match result {
                    Ok(document) => {
                        self.recover.apply_document(&document, elapsed, applied);
                        if self.recover.stopped {
                            // The batch reached a boundary and said so itself; the numbers
                            // are the ones it printed.
                            self.recover.mark_stopped();
                        }
                    }
                    Err(err) => {
                        if stopped_by_user {
                            // Killed inside the grace period, or a service too old to know
                            // `--stop-file`. The checkpoint is the truth: read it now and
                            // report a resumable stop rather than a failure.
                            if let Some(document) = job.read_checkpoint_now() {
                                self.recover.apply_progress_document(&document);
                            }
                            self.recover.mark_stopped();
                        } else {
                            self.recover.mark_failed(err);
                        }
                    }
                }
                self.recover_job = None;
                self.footer = Some(self.recover.summary_line());
                self.rebuild();
            }
        }
    }

    fn press(&mut self, button_id: &str, ctx: &eframe::egui::Context) {
        // The update pill is drawn by `update::draw` (it animates), not in the footer bar.
        if button_id == update::UPDATE_BUTTON_ID {
            self.start_update_check();
            return;
        }
        let buttons = match self.tab {
            Tab::Overview => &self.overview.buttons,
            Tab::Recover => &self.recover.buttons,
            Tab::Doctor => &self.doctor.buttons,
        };
        let Some(action) = action_for(button_id, buttons) else {
            return;
        };

        match action {
            DashboardAction::Close => {
                ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Close);
            }
            DashboardAction::OpenRecover { ref incident } => {
                if let Some(dir) = incident {
                    self.recover.set_incident(dir);
                }
                self.tab = Tab::Recover;
            }
            DashboardAction::DoctorRescan => self.start_doctor(false),
            DashboardAction::DoctorRepair => self.start_doctor(true),
            DashboardAction::DoctorSupportBundle => self.start_support_bundle(),
            // The button that says "do not resume this — drop the stale approval". It is not an
            // IPC action: it writes the allowlist under %ProgramData%, so it needs a child
            // process and (for a standard user) a UAC prompt (hardening wave 14).
            DashboardAction::RemoveFromAllowlist { ref image } => {
                self.start_allowlist_remove(image.clone());
            }
            DashboardAction::DoctorExport => {
                self.footer = Some(match self.doctor.export() {
                    Ok(path) => format!("진단 JSON을 저장했습니다: {}", path.display()),
                    Err(err) => format!("진단 JSON 저장 실패: {err}"),
                });
            }
            DashboardAction::RecoverDryRun => {
                self.recover.set_applying(false);
                self.start_recover(false);
            }
            DashboardAction::RecoverApply => {
                self.recover.set_applying(true);
                self.start_recover(true);
            }
            DashboardAction::RecoverResume => {
                // One press continues exactly what the stop interrupted: every request
                // already carries `--resume`, so the finished files are proved and skipped.
                self.recover.set_applying(true);
                self.start_recover(true);
            }
            DashboardAction::RecoverStop => {
                // 1. The file the batch polls (it stops at its next file boundary).
                // 2. The numbers on screen read the checkpoint immediately, so the user sees
                //    how much is finished before the child has even exited.
                // 3. The job arms the kill fallback for a batch that never reaches a
                //    boundary (a wedged handle, an older service).
                if let Some(flag) = self.recover.request_stop() {
                    if let Some(document) = self
                        .recover_job
                        .as_ref()
                        .and_then(|job| job.read_checkpoint_now())
                    {
                        self.recover.apply_progress_document(&document);
                    }
                    if let Some(job) = self.recover_job.as_mut() {
                        job.request_stop(Some(flag));
                    }
                }
                self.footer = Some(self.recover.summary_line());
                self.rebuild();
            }
            // The response buttons send the same authorized IPC action the menu does — over the
            // pipe when this window is elevated, or through the elevated one-shot child when it
            // is a standard user (issue #36).
            action => {
                let Some(user_action) = action.to_user_action() else {
                    return;
                };
                self.start_action(user_action);
            }
        }
    }
}

#[cfg(windows)]
impl eframe::App for DashboardApp {
    fn update(&mut self, ctx: &eframe::egui::Context, _frame: &mut eframe::Frame) {
        use eframe::egui::{self, Margin, RichText, Stroke};

        self.poll_jobs();
        self.poll_status();
        if self.last_refresh.elapsed().as_millis() as u64 >= REFRESH_MS {
            // A toast raised while the window is open puts its `!` here within a second.
            self.alert = crate::alert::load_from(&crate::alert::path());
            self.refresh();
            self.poll_update_file();
        }

        // Header: title, refresh hint and the tab strip (mockup 1..3, identical on all tabs).
        egui::TopBottomPanel::top("blackwall_header")
            .frame(
                egui::Frame::none()
                    .fill(rgb(theme::BG))
                    .inner_margin(Margin::symmetric(16.0, 10.0)),
            )
            .show(ctx, |ui| {
                // Crimson data streams rising behind the brand row, fading to black on the left.
                let time = ui.input(|input| input.time) as f32;
                paint_data_streams(ui, ui.max_rect(), time, 0.32);
                ui.horizontal(|ui| {
                    logo::draw(ui, 46.0);
                    // A thin neon bar between the emblem and the wordmark.
                    let (bar, _) =
                        ui.allocate_exact_size(egui::vec2(3.0, 40.0), egui::Sense::hover());
                    ui.painter().rect_filled(
                        bar,
                        1.5,
                        mix(theme::ACCENT, theme::ACCENT_DEEP, 0.35),
                    );
                    ui.vertical(|ui| {
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new("BLACKWALL")
                                .size(20.0)
                                .strong()
                                .extra_letter_spacing(3.0)
                                .color(rgb(theme::TEXT)),
                        );
                        ui.label(
                            RichText::new("// 보호 상태 대시보드")
                                .monospace()
                                .size(11.5)
                                .color(mix(theme::ACCENT, theme::TEXT, 0.12)),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let open = self.console.is_some();
                        let green = rgb(theme::TERMINAL);
                        let console_button = egui::Button::new(
                            RichText::new(if open {
                                "× 콘솔 닫기"
                            } else {
                                ">_ 로그 콘솔"
                            })
                            .monospace()
                            .size(12.5)
                            .color(green),
                        )
                        .min_size(egui::vec2(0.0, 30.0))
                        .fill(mix(
                            theme::BG,
                            theme::TERMINAL,
                            if open { 0.18 } else { 0.08 },
                        ))
                        .stroke(Stroke::new(1.0_f32, green));
                        if ui
                            .add(console_button)
                            .on_hover_text("서비스 로그를 보고 복사합니다")
                            .clicked()
                        {
                            self.console = if open {
                                None
                            } else {
                                Some(console::ConsoleView::open())
                            };
                            self.story_opened = None;
                        }
                        if self.alert.is_some() {
                            // A pulsing "!" — the alert the toast announced, not yet read.
                            let (rect, response) = ui
                                .allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::click());
                            let t = ui.input(|i| i.time) as f32;
                            let pulse = (t * 4.0).sin() * 0.5 + 0.5;
                            ui.ctx()
                                .request_repaint_after(std::time::Duration::from_millis(33));
                            let painter = ui.painter();
                            painter.circle_filled(
                                rect.center(),
                                15.0 + 3.0 * pulse,
                                rgb(theme::BAD).gamma_multiply(0.25 * (1.0 - pulse)),
                            );
                            painter.circle_filled(rect.center(), 13.0, rgb(theme::BAD));
                            painter.text(
                                rect.center(),
                                egui::Align2::CENTER_CENTER,
                                "!",
                                egui::FontId::proportional(18.0),
                                egui::Color32::WHITE,
                            );
                            if response
                                .on_hover_text(
                                    "확인이 필요한 일이 있습니다 — 눌러서 무슨 일인지 보기",
                                )
                                .clicked()
                            {
                                self.console = Some(console::ConsoleView::open());
                                self.story_opened = Some(std::time::Instant::now());
                            }
                        }
                        ui.label(
                            RichText::new("● LIVE · 1s")
                                .monospace()
                                .size(11.5)
                                .color(rgb(theme::GOOD)),
                        );
                    });
                });
                ui.add_space(6.0);
                // Crimson hairline under the brand row, brightest at the right (the wall).
                let (line, _) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), 2.0),
                    egui::Sense::hover(),
                );
                let painter = ui.painter();
                painter.rect_filled(line, 0.0, rgb(theme::ACCENT_DIM).gamma_multiply(0.65));
                let hot = egui::Rect::from_min_size(
                    egui::pos2(line.left() + line.width() * 0.45, line.top()),
                    egui::vec2(line.width() * 0.55, line.height()),
                );
                painter.rect_filled(hot, 0.0, rgb(theme::ACCENT).gamma_multiply(0.6));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    for tab in Tab::ALL {
                        let active = tab == self.tab && self.console.is_none();
                        let (fill, stroke, text) = if active {
                            (
                                mix(theme::PANEL, theme::ACCENT, 0.25),
                                rgb(theme::ACCENT),
                                rgb(theme::TEXT),
                            )
                        } else {
                            (rgb(theme::PANEL), rgb(theme::LINE), rgb(theme::MUTED))
                        };
                        let button =
                            egui::Button::new(RichText::new(tab.label()).size(13.0).color(text))
                                .min_size(egui::vec2(0.0, 30.0))
                                .fill(fill)
                                .stroke(Stroke::new(1.0_f32, stroke))
                                .rounding(6.0);
                        if ui.add(button).clicked() {
                            self.tab = tab;
                            self.console = None;
                            self.story_opened = None;
                        }
                    }
                });
            });

        // Footer: the tab's action bar, then the last result/status line.
        egui::TopBottomPanel::bottom("blackwall_actions")
            .frame(
                egui::Frame::none()
                    .fill(rgb(theme::BG))
                    .inner_margin(Margin::symmetric(16.0, 10.0)),
            )
            .show(ctx, |ui| {
                let buttons = match self.tab {
                    Tab::Overview => self.overview.buttons.clone(),
                    Tab::Recover => self.recover.buttons.clone(),
                    Tab::Doctor => self.doctor.buttons.clone(),
                };
                let mut pressed: Option<String> = None;
                ui.horizontal(|ui| {
                    for button in buttons
                        .iter()
                        .filter(|button| button.id != "dashboard:close")
                    {
                        if ui.add(button_widget(button)).clicked() {
                            pressed = Some(button.id.clone());
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(close) = buttons.iter().find(|b| b.id == "dashboard:close") {
                            if ui.add(button_widget(close)).clicked() {
                                pressed = Some(close.id.clone());
                            }
                        }
                    });
                });
                if let Some(id) = pressed {
                    self.press(&id, ctx);
                }

                let hint = match self.tab {
                    Tab::Recover => self.recover.hint_line(),
                    Tab::Doctor => self.doctor.export_line(),
                    Tab::Overview => None,
                };
                let mut line = |text: &str, tone: Tone| {
                    ui.label(RichText::new(text).size(11.5).color(rgb(tone.rgb())));
                };
                if let Some(hint) = hint {
                    line(&hint, Tone::Neutral);
                }
                let busy = self
                    .doctor_job
                    .as_ref()
                    .map(DoctorJob::elapsed_label)
                    .or_else(|| self.recover_job.as_ref().map(Job::elapsed_label))
                    .or_else(|| self.update_job.as_ref().map(UpdateJob::elapsed_label));
                if let Some(elapsed) = busy {
                    line(&format!("작업 진행 중 · {elapsed}"), Tone::Accent);
                }
                if let Some(footer) = self.footer.clone() {
                    line(&one_line(&footer), Tone::Neutral);
                }
                if let Some(result) = self.overview.last_result.clone() {
                    line(&one_line(&result), Tone::Good);
                }
                if let Some(error) = self.overview.error.clone() {
                    line(&one_line(&error), Tone::Warn);
                }
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(rgb(theme::BG))
                    .inner_margin(Margin::symmetric(16.0, 4.0)),
            )
            .show(ctx, |ui| {
                // The body backdrop: the same crimson streams, toned down so cards stay legible.
                let time = ui.input(|input| input.time) as f32;
                paint_data_streams(ui, ui.max_rect(), time, 0.16);
                if let Some(console) = self.console.as_mut() {
                    if let (Some(alert), Some(opened)) = (&self.alert, self.story_opened) {
                        if console::draw_story(ui, alert, opened) {
                            crate::alert::clear_at(&crate::alert::path());
                            self.alert = None;
                            self.story_opened = None;
                        }
                        if opened.elapsed().as_secs_f32() < 1.2 {
                            ctx.request_repaint();
                        }
                    }
                    if console.draw(ui) {
                        ctx.request_repaint();
                    }
                    return;
                }
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.tab {
                        Tab::Overview => {
                            if overview::draw(ui, &self.overview, &mut self.update_anim) {
                                self.press(update::UPDATE_BUTTON_ID, ctx);
                            }
                        }
                        Tab::Recover => recover::draw(ui, &mut self.recover),
                        Tab::Doctor => doctor::draw(ui, &self.doctor),
                    });
            });

        // The dashboard is an on-demand view: poll only while it is open (the console's cursor
        // blinks at 500 ms, so 250 ms keeps it alive too).
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Nothing to keep: the view models are plain data and the context is dropped by
        // eframe right after this call (KH-003).
    }
}

/// Draws a status pill (`PASS`, `정상`, `격리 대기`, …) in its own colour.
#[cfg(windows)]
pub fn badge(ui: &mut eframe::egui::Ui, badge: &Badge) {
    use eframe::egui::{Frame, Margin, RichText, Stroke};

    Frame::none()
        .fill(mix(theme::CARD, badge.tone.rgb(), 0.18))
        .stroke(Stroke::new(1.0_f32, rgb(badge.tone.rgb())))
        .rounding(4.0)
        .inner_margin(Margin::symmetric(6.0, 2.0))
        .show(ui, |ui| {
            ui.label(
                RichText::new(&badge.text)
                    .size(11.0)
                    .color(rgb(badge.tone.rgb())),
            );
        });
}

/// One action-bar button in the approved style (dark fill, coloured text and border).
#[cfg(windows)]
pub fn button_widget(button: &ActionButton) -> eframe::egui::Button<'_> {
    use eframe::egui::{Button, RichText, Stroke};

    let color = if button.enabled {
        rgb(button.tone.rgb())
    } else {
        rgb(theme::MUTED)
    };
    let fill = if button.enabled {
        mix(theme::CARD, button.tone.rgb(), 0.12)
    } else {
        rgb(theme::PANEL)
    };
    let stroke = if button.enabled {
        Stroke::new(1.0_f32, rgb(button.tone.rgb()))
    } else {
        Stroke::new(1.0_f32, rgb(theme::LINE))
    };
    Button::new(RichText::new(&button.label).size(13.0).color(color))
        .min_size(eframe::egui::vec2(0.0, 32.0))
        .fill(fill)
        .stroke(stroke)
        .rounding(6.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dashboard_child_is_open_only_while_it_has_not_exited() {
        // The tray spawns a second child exactly when this is false (#27).
        assert!(still_open(&Ok(None)), "running -> no second spawn");
        assert!(!still_open(&Ok(Some(std::process::ExitStatus::default()))));
        assert!(!still_open(&Err(std::io::Error::other("gone"))));
        for tab in Tab::ALL {
            assert_eq!(Tab::from_id(tab.id()), Some(tab));
            assert_eq!(child_args(tab), ["--dashboard", "--tab", tab.id()]);
        }
        assert_eq!(Tab::from_id("settings"), None);
    }

    #[test]
    fn the_three_tabs_have_stable_ids_and_labels() {
        assert_eq!(Tab::ALL.len(), 3);
        assert_eq!(Tab::Overview.id(), "overview");
        assert_eq!(Tab::Recover.id(), "recover");
        assert_eq!(Tab::Doctor.id(), "doctor");
        assert_eq!(Tab::Overview.label(), "보호 상태 · 위협 대응");
        assert_eq!(Tab::Recover.label(), "추출 키 복구 위저드");
        assert_eq!(Tab::Doctor.label(), "자가진단 (--doctor)");
    }

    #[test]
    fn the_palette_is_the_cyberpunk_blackwall_theme() {
        // Pitch black backing with crimson data streams (the reference still), a neon emerald
        // for healthy/done states and an amber for notices.
        assert_eq!(theme::BG, (5, 5, 10));
        assert_eq!(theme::PANEL, (11, 10, 18));
        assert_eq!(theme::CARD, (18, 16, 26));
        assert_eq!(theme::ACCENT, (255, 26, 45));
        assert_eq!(theme::ACCENT_DEEP, (200, 13, 31));
        assert_eq!(theme::ACCENT_DIM, (77, 4, 11));
        assert_eq!(theme::GOOD, (46, 245, 150));
        assert_eq!(theme::WARN, (255, 176, 32));
        assert_eq!(theme::BAD, (255, 58, 92));
        assert_eq!(theme::TERMINAL, (51, 255, 102));
        assert_eq!(Tone::Good.rgb(), theme::GOOD);
        assert_eq!(Tone::Bad.name(), "bad");
        assert_eq!(Tone::Accent.name(), "accent");
        // The emblem tile is the same pitch black as the window backdrop.
        assert_eq!(logo::ink::TILE, (5, 5, 10, 255));
        // Green stays clearly greener than the crimson accent (the update button turns
        // emerald when last checked, while idle/checking stays crimson).
        assert!(theme::GOOD.1 > theme::GOOD.0 * 4);
        assert!(theme::ACCENT.0 > theme::ACCENT.1 * 8);
    }

    #[test]
    fn badges_follow_the_doctor_and_recovery_vocabularies() {
        assert_eq!(Badge::of_status("PASS"), Badge::new("PASS", Tone::Good));
        assert_eq!(Badge::of_status("WARN"), Badge::new("WARN", Tone::Warn));
        assert_eq!(Badge::of_status("FAIL"), Badge::new("FAIL", Tone::Bad));
        assert_eq!(Badge::of_status("VERIFIED"), Badge::new("PASS", Tone::Good));
        assert_eq!(Badge::of_status("PROBABLE").tone, Tone::Warn);
        assert_eq!(Badge::of_status("UNMATCHED").tone, Tone::Bad);
    }

    #[test]
    fn only_the_response_buttons_reach_the_service() {
        assert!(DashboardAction::Resume { pid: 4 }
            .to_user_action()
            .is_some());
        assert!(DashboardAction::Terminate { pid: 4 }
            .to_user_action()
            .is_some());
        assert!(DashboardAction::SetHostIsolation { isolate: true }
            .to_user_action()
            .is_some());
        for action in [
            DashboardAction::Close,
            DashboardAction::OpenRecover { incident: None },
            DashboardAction::RecoverDryRun,
            DashboardAction::RecoverApply,
            DashboardAction::RecoverStop,
            DashboardAction::RecoverResume,
            DashboardAction::DoctorRescan,
            DashboardAction::DoctorRepair,
            DashboardAction::DoctorExport,
            DashboardAction::DoctorSupportBundle,
            DashboardAction::RemoveFromAllowlist {
                image: r"C:\Apps\agent.exe".to_string(),
            },
        ] {
            assert!(action.to_user_action().is_none(), "{action:?}");
        }
    }

    #[test]
    fn action_for_ignores_disabled_buttons_and_unknown_ids() {
        let buttons = vec![
            ActionButton::new(
                "dashboard:close",
                "[닫기]",
                true,
                DashboardAction::Close,
                Tone::Neutral,
            ),
            ActionButton::new(
                "dashboard:resume:0",
                "[오탐: 재개]",
                false,
                DashboardAction::Resume { pid: 0 },
                Tone::Good,
            ),
        ];
        assert_eq!(
            action_for("dashboard:close", &buttons),
            Some(DashboardAction::Close)
        );
        assert_eq!(action_for("dashboard:resume:0", &buttons), None);
        assert_eq!(action_for("nope", &buttons), None);
    }

    #[test]
    fn uptime_is_formatted_compactly() {
        assert_eq!(format_duration(9), "9s");
        assert_eq!(format_duration(65), "1m 05s");
        assert_eq!(format_duration(3_725), "1h 02m 05s");
    }

    #[test]
    fn the_korean_font_is_found_when_installed() {
        let dir = std::env::temp_dir().join(format!(
            "bw_dashboard_font_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        assert_eq!(korean_font_in(&dir), None);
        let font = dir.join("malgun.ttf");
        std::fs::write(&font, b"not really a font").expect("write");
        assert_eq!(korean_font_in(&dir), Some(font));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_refresh_path_applies_a_snapshot_or_an_error() {
        let mut state = TrayState::disconnected("not queried");
        refresh(&mut state, || {
            Ok(StatusSnapshot {
                protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
                service_version: "0.1.0".to_string(),
                protected: true,
                host_isolated: false,
                uptime_secs: 1,
                frozen_processes: Vec::new(),
                active_alerts: 0,
                watched_directories: vec![r"C:\Users\me\Documents".to_string()],
                captured_at_ms: 1,
                frozen_truncated: 0,
            })
        });
        assert!(state.connected);
        assert!(state.last_error.is_none());

        refresh(&mut state, || Err("pipe unavailable".to_string()));
        assert!(!state.connected);
        assert_eq!(state.last_error.as_deref(), Some("pipe unavailable"));
    }

    #[test]
    fn the_dump_stays_one_fact_per_line() {
        let mut out = String::new();
        push_field(&mut out, "detail", Some("first\nsecond"));
        push_field(&mut out, "missing", None);
        assert_eq!(out, " detail=first second");
    }

    #[test]
    fn export_names_cannot_escape_their_folder() {
        assert_eq!(file_safe("inc_1/../x"), "inc_1_.._x");
        assert_eq!(file_safe("doctor-20261212.json"), "doctor-20261212.json");
    }

    /// Prints the three tabs' view models with realistic data.
    ///
    /// Ignored by default: it is not an assertion, it is how
    /// `docs/reports/screenshots/20261212_*` are generated on a Linux host (there is no
    /// window here). Run with `--ignored --nocapture` and pipe the three sections apart.
    #[test]
    #[ignore = "preview generator: cargo test -p blackwall-tray -- --ignored --nocapture"]
    fn preview_dumps_the_three_tabs() {
        use blackwall_core::ipc::{FrozenProcess, PROTOCOL_VERSION};

        let dump_dir = std::env::temp_dir().join(format!(
            "bw_preview_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dump_dir).expect("dir");
        let quarantine = dump_dir.join("inc_1765500000000_14820");
        std::fs::create_dir_all(&quarantine).expect("quarantine");
        std::fs::write(
            quarantine.join("key_candidates.json"),
            r#"{"schema_version":1,"pid":14820,"candidate_count":1,"candidates":[
                {"offset":1024,"variant":"AES-256","key_len":32,"schedule_len":240,
                 "key_hex":"4a9f00112233445566778899aabbc812"}]}"#,
        )
        .expect("keys");

        let mut state = TrayState::disconnected("preview");
        state.apply_status(StatusSnapshot {
            protocol_version: PROTOCOL_VERSION,
            service_version: "0.1.0".to_string(),
            protected: true,
            host_isolated: false,
            uptime_secs: 7_530,
            frozen_processes: vec![FrozenProcess {
                pid: 14820,
                group_id: 14_820,
                image_path: r"C:\BlackWallSandbox\blackwall-sim.exe".to_string(),
                score: 125,
                frozen_at_ms: 1_765_500_000_033,
                // Windows-style for the picture: this is what the service reports.
                dump_path: Some(
                    r"C:\ProgramData\BlackWall\Quarantine\inc_1765500000000_14820\fast_rw_dump.bin"
                        .to_string(),
                ),
                quarantine_dir: Some(
                    r"C:\ProgramData\BlackWall\Quarantine\inc_1765500000000_14820".to_string(),
                ),
                suspended: true,
            }],
            active_alerts: 1,
            watched_directories: vec![r"C:\BlackWallSandbox".to_string()],
            captured_at_ms: 1_765_500_030_000,
            frozen_truncated: 0,
        });

        let incident = incident::parse(
            r#"{
                "schema_version": 1, "pid": 14820,
                "image_path": "C:\\BlackWallSandbox\\blackwall-sim.exe",
                "score": 125, "severity": "critical", "frozen": true, "latency_ms": 33,
                "detected_at_ms": 1765500000000, "generated_at_ms": 1765500000033,
                "suspended_pids": [14820, 14821],
                "signals": [{"code": "canary_modify", "weight": 100, "occurrences": 3},
                            {"code": "entropy_spike", "weight": 25, "occurrences": 1}],
                "dump": {"path": "C:\\q\\fast_rw_dump.bin", "bytes_written": 1468006,
                         "regions": 1200, "elapsed_ms": 9, "full_dump": false},
                "key_scan": {"path": "C:\\q\\key_candidates.json", "candidate_count": 1},
                "response_steps": ["tree:[14820, 14821]", "suspend:14820:ok",
                                   "isolate:14820:ok",
                                   "dump:14820:1468006:C:\\q\\fast_rw_dump.bin"],
                "errors": []
            }"#,
        )
        .expect("incident");

        let doctor_document = serde_json::json!({
            "schema_version": 1, "generated_at_ms": 1765500030000u64, "platform": "windows",
            "elevated": true, "overall": "WARN", "passed": 5, "warned": 2, "failed": 0,
            "checks": [
                {"id": "kernel-port", "status": "WARN", "detail": "blackwall_flt.sys not loaded (user-mode fallback active)"},
                {"id": "etw", "status": "PASS", "detail": "Kernel-Process/File session open"},
                {"id": "intel-db", "status": "PASS", "detail": "quick_check ok, 48210 IOCs cached"},
                {"id": "config-json", "status": "PASS", "detail": "allowlist.json, registry.json parseable"},
                {"id": "font", "status": "PASS", "detail": "malgun.ttf found"},
                {"id": "data-dir", "status": "PASS", "detail": "4/4 decoys intact"},
                {"id": "driver-staging", "status": "WARN", "detail": "blackwall_flt.sys staged but not loaded"}
            ]
        });
        let doctor = DoctorView::from_document(&doctor_document, "0.3s".to_string());

        let mut recover = RecoverView::new().with_incident(&quarantine.display().to_string());
        recover.apply_document(
            &serde_json::json!({
                "schema_version": 1,
                "incident_dir": quarantine.display().to_string(),
                "scan_dir": quarantine.display().to_string(),
                "dry_run": true, "key_candidates": 1, "files_scanned": 3,
                "key_candidates_path": quarantine.join("key_candidates.json").display().to_string(),
                "verified": 2, "probable": 1, "unmatched": 0, "written": 0,
                "files": [
                    {"path": "C:\\BlackWallSandbox\\report_2026_q4.docx.locked",
                     "status": "VERIFIED", "method": "container", "key_index": 0,
                     "mode": "CBC", "key_variant": "AES-256",
                     "encrypted_bytes": 1468050, "plaintext_bytes": 1468006,
                     "plaintext_magic": "PK/DOCX", "suggested_name": "report_2026_q4.docx"},
                    {"path": "C:\\BlackWallSandbox\\budget_sheet.xlsx.locked",
                     "status": "VERIFIED", "method": "container", "key_index": 0,
                     "mode": "CBC", "key_variant": "AES-256",
                     "encrypted_bytes": 430080, "plaintext_bytes": 430000,
                     "plaintext_magic": "PK/XLSX", "suggested_name": "budget_sheet.xlsx"},
                    {"path": "C:\\BlackWallSandbox\\design_notes.pdf.enc",
                     "status": "PROBABLE", "method": "raw_cbc", "key_index": 0,
                     "mode": "CBC", "encrypted_bytes": 911360, "plaintext_bytes": 911000,
                     "plaintext_magic": "%PDF-1.", "suggested_name": "design_notes.pdf",
                     "note": "형식 서명만 일치"}
                ],
                "warnings": []
            }),
            "0.4s".to_string(),
            false,
        );

        // Example paths a reader can recognise (the key file is still read from the temp dir).
        recover.incident_dir =
            r"C:\ProgramData\BlackWall\Quarantine\inc_1765500000000_14820".to_string();
        recover.scan_dir = r"C:\Users\dev\Documents".to_string();
        recover.output_dir =
            r"C:\Users\dev\AppData\Local\BlackWall\Recovered\inc_1765500000000_14820".to_string();

        let overview = build_view_with(
            &state,
            &DashboardInputs {
                incident: Some(&incident),
                doctor: Some(&doctor),
                recover: Some(&recover),
            },
        );
        println!("===== overview =====");
        print!("{}", overview.render_text());
        println!("===== recover =====");
        print!("{}", recover.render_text());
        println!("===== doctor =====");
        print!("{}", doctor.render_text());
        println!("===== end =====");
        std::fs::remove_dir_all(&dump_dir).ok();
    }

    #[cfg(not(windows))]
    #[test]
    fn opening_the_dashboard_outside_windows_explains_the_limit() {
        // On Windows this test would create a real window; there the CI smoke script is
        // what exercises the dashboard instead (it has a desktop-less session).
        let err =
            open_on(TrayState::disconnected("test"), Tab::Overview).expect_err("Windows-only");
        assert!(err.contains("--print-dashboard"), "{err}");
    }
}
