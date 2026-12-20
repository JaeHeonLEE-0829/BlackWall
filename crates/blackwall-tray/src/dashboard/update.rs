//! The one-click program-update button on the overview tab.
//!
//! ```text
//! ┌ 프로그램 업데이트                                        [최신] ┐
//! │  ╭───────────────────────╮                                    │
//! │  │ ✓ 최신 버전           │  ← springy, glowing pill button     │
//! │  ╰───────────────────────╯                                    │
//! │  v1.1.0 사용 중 · 최신 버전입니다                             │
//! └────────────────────────────────────────────────────────────────┘
//! ```
//!
//! ## What one press does
//!
//! `blackwall-tray` is an ordinary-user process, so the update goes through the same elevated
//! one-shot the tray menu uses ([`UPDATE_ARGS`] = `--app-update-check --app-update-apply`,
//! launched with `ShellExecuteExW runas` from a worker thread; the window never blocks).
//! The structured answer is not stdout — an elevated `ShellExecuteExW` child has no pipe to
//! us — it is `%ProgramData%\BlackWall\app_update.json` (the state the service writes) plus
//! the child's exit code, which is exactly what [`UpdateOutcome`] carries back.
//!
//! ## Layering
//!
//! [`UpdateState`], [`resolve_outcome`] and [`button_for`] are plain data so the whole state
//! machine and every Korean sentence are unit tested on Linux (KH-028). The Windows-only
//! [`UpdateAnim`] / [`draw`] only paints what the model decided.
//!
//! ## States
//!
//! `Idle` → (click) → `Checking` → `UpToDate` (green, check) / `Installing` (green, check;
//! the installer was started) / `Available` (amber, a release was found and announced) /
//! `Failed` (red; orange when the user declined UAC or turned updates off).

use blackwall_core::upgrade::{AppUpdatePhase, AppUpdatePolicy, AppUpdateState};

use super::{Badge, Tone};
use crate::model::TrayState;

/// Stable button id printed by `--print-dashboard` and used by the window.
pub const UPDATE_BUTTON_ID: &str = "dashboard:update";

/// The elevated one-shot arguments: check now, and install if a newer release exists.
///
/// Shared with the tray menu's `[새 버전 … 설치]` row (`crate::app_update_install`) so both
/// entry points run the exact same command.
pub const UPDATE_ARGS: [&str; 2] = ["--app-update-check", "--app-update-apply"];

/// Which state the button is in, with what the screen needs to say about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateState {
    /// Nothing has been checked yet (no `app_update.json`).
    Idle,
    /// The elevated one-shot is running.
    Checking,
    /// The installed version is the newest.
    UpToDate {
        /// Installed version.
        current: String,
    },
    /// A newer release is known and waits for a click.
    Available {
        /// Installed version.
        current: String,
        /// Version the release installs.
        latest: String,
        /// Whether the release changes the kernel driver.
        driver_changed: bool,
    },
    /// The installer was started (the state file says `applying`).
    Installing {
        /// Version being installed.
        latest: String,
    },
    /// A check or install failed, or did not run (UAC declined, updates off).
    Failed {
        /// One sentence for the caption (already Korean).
        reason: String,
        /// `true` for a notice (orange) rather than a hard failure (red).
        gentle: bool,
    },
}

/// The state without its payload — what the animation compares between frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateKind {
    /// [`UpdateState::Idle`].
    Idle,
    /// [`UpdateState::Checking`].
    Checking,
    /// [`UpdateState::UpToDate`].
    UpToDate,
    /// [`UpdateState::Available`].
    Available,
    /// [`UpdateState::Installing`].
    Installing,
    /// [`UpdateState::Failed`].
    Failed,
}

impl UpdateState {
    /// The payload-free kind.
    pub fn kind(&self) -> UpdateKind {
        match self {
            UpdateState::Idle => UpdateKind::Idle,
            UpdateState::Checking => UpdateKind::Checking,
            UpdateState::UpToDate { .. } => UpdateKind::UpToDate,
            UpdateState::Available { .. } => UpdateKind::Available,
            UpdateState::Installing { .. } => UpdateKind::Installing,
            UpdateState::Failed { .. } => UpdateKind::Failed,
        }
    }

    /// Stable wire name for `--print-dashboard`.
    pub const fn wire_name(&self) -> &'static str {
        match self {
            UpdateState::Idle => "idle",
            UpdateState::Checking => "checking",
            UpdateState::UpToDate { .. } => "up_to_date",
            UpdateState::Available { .. } => "available",
            UpdateState::Installing { .. } => "installing",
            UpdateState::Failed { .. } => "failed",
        }
    }

    /// Colour intent of the button for this state.
    ///
    /// Green is reserved for "nothing to do / done": up to date, or the installer started.
    pub fn tone(&self) -> Tone {
        match self {
            UpdateState::Idle | UpdateState::Checking | UpdateState::Available { .. } => {
                Tone::Accent
            }
            UpdateState::UpToDate { .. } | UpdateState::Installing { .. } => Tone::Good,
            UpdateState::Failed { gentle, .. } => {
                if *gentle {
                    Tone::Warn
                } else {
                    Tone::Bad
                }
            }
        }
    }
}

/// How one elevated run ended, as the worker thread reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
    /// Updates are off in the policy: nothing was launched (no UAC prompt).
    PolicyOff,
    /// The elevated one-shot exited; `state` is `app_update.json` as it stands afterwards.
    Finished {
        /// Process exit code of `blackwall-svc`.
        exit_code: i32,
        /// The state file read right after the child exited.
        state: Option<AppUpdateState>,
    },
    /// The user declined the UAC prompt.
    Declined,
    /// The wait ran out; the child may still be working.
    TimedOut {
        /// The state file read when the wait ended.
        state: Option<AppUpdateState>,
    },
    /// The elevated child could not be started.
    LaunchFailed(String),
}

/// The elevated arguments for a policy, or `None` when updates are off.
///
/// Turning updates off is the user's choice (tray menu); a dashboard button must not pop a
/// UAC prompt to ask the question they already disabled.
pub fn launch_args(policy: AppUpdatePolicy) -> Option<Vec<String>> {
    policy
        .checks()
        .then(|| UPDATE_ARGS.iter().map(|arg| (*arg).to_string()).collect())
}

/// The worker thread: run the elevated one-shot and read what it left behind.
///
/// The real work: `blackwall-svc.exe --app-update-check --app-update-apply` through UAC
/// (`crate::run_elevated_svc`, the same path the tray menu's install row uses). The service
/// verifies the signed manifest, stages the MSI and starts `msiexec`; the *answer* is
/// `app_update.json` (structured, written by the service) plus the child's exit code, because
/// an elevated `ShellExecuteExW` child has no stdout pipe to this process.
///
/// Runs on a worker thread; nothing here touches the UI.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn run_one_shot() -> UpdateOutcome {
    let root = crate::paths::service_data_root();
    let policy =
        blackwall_core::upgrade::load_policy(&root.join(blackwall_core::upgrade::POLICY_FILE))
            .policy;
    let Some(args) = launch_args(policy) else {
        return UpdateOutcome::PolicyOff;
    };
    let state_path = root.join(blackwall_core::upgrade::STATE_FILE);
    match crate::run_elevated_svc(args) {
        Ok(crate::elevate::ElevationOutcome::Finished { exit_code, .. }) => {
            UpdateOutcome::Finished {
                exit_code,
                state: AppUpdateState::read(&state_path),
            }
        }
        Ok(crate::elevate::ElevationOutcome::Declined) => UpdateOutcome::Declined,
        Ok(crate::elevate::ElevationOutcome::TimedOut { .. }) => UpdateOutcome::TimedOut {
            state: AppUpdateState::read(&state_path),
        },
        Ok(crate::elevate::ElevationOutcome::Failed(detail)) => UpdateOutcome::LaunchFailed(detail),
        Err(detail) => UpdateOutcome::LaunchFailed(detail),
    }
}

/// Current installed version as the button names it.
pub fn current_version(state: &TrayState) -> String {
    if let Some(update) = &state.app_update {
        if !update.current_version.is_empty() {
            return update.current_version.clone();
        }
    }
    if let Some(status) = &state.status {
        if !status.service_version.is_empty() {
            return status.service_version.clone();
        }
    }
    env!("CARGO_PKG_VERSION").to_string()
}

/// The state `app_update.json` describes, when no job of ours is running.
pub fn from_app_update(app: Option<&AppUpdateState>) -> UpdateState {
    let Some(app) = app else {
        return UpdateState::Idle;
    };
    match app.phase {
        AppUpdatePhase::Idle => UpdateState::Idle,
        AppUpdatePhase::UpToDate => UpdateState::UpToDate {
            current: app.current_version.clone(),
        },
        AppUpdatePhase::Available | AppUpdatePhase::Staged => match &app.available {
            Some(release) => UpdateState::Available {
                current: app.current_version.clone(),
                latest: release.version.clone(),
                driver_changed: release.driver_changed,
            },
            // A phase without a release names nothing: ask for a check rather than invent one.
            None => UpdateState::Idle,
        },
        AppUpdatePhase::Applying => UpdateState::Installing {
            latest: app
                .available
                .as_ref()
                .map(|release| release.version.clone())
                .unwrap_or_else(|| app.current_version.clone()),
        },
        AppUpdatePhase::Failed => UpdateState::Failed {
            reason: app
                .detail
                .clone()
                .unwrap_or_else(|| "이유가 기록되지 않았습니다".to_string()),
            gentle: false,
        },
    }
}

/// Folds the worker's answer into the next button state.
///
/// The state file is the source of truth for *what happened*; the exit code and the
/// elevation outcome explain a run that left no usable state behind (a declined prompt, a
/// timeout, a crash).
pub fn resolve_outcome(fallback_current: &str, outcome: UpdateOutcome) -> UpdateState {
    match outcome {
        UpdateOutcome::PolicyOff => UpdateState::Failed {
            reason: "업데이트가 '사용 안 함'으로 설정되어 있습니다 — 트레이 메뉴에서 '알림만'이나 '자동 적용'으로 바꿀 수 있습니다".to_string(),
            gentle: true,
        },
        UpdateOutcome::Declined => UpdateState::Failed {
            reason: "관리자 권한 승인을 취소했습니다 — 업데이트를 실행하지 않았습니다".to_string(),
            gentle: true,
        },
        UpdateOutcome::LaunchFailed(detail) => UpdateState::Failed {
            reason: detail,
            gentle: false,
        },
        UpdateOutcome::Finished { exit_code, state } => {
            if let Some(state) = state.as_ref().filter(|s| s.phase == AppUpdatePhase::Applying) {
                return UpdateState::Installing {
                    latest: state
                        .available
                        .as_ref()
                        .map(|release| release.version.clone())
                        .unwrap_or_else(|| fallback_current.to_string()),
                };
            }
            if exit_code != 0 {
                let reason = state
                    .and_then(|state| state.detail)
                    .unwrap_or_else(|| format!("업데이트 서비스가 종료 코드 {exit_code}로 끝났습니다"));
                return UpdateState::Failed {
                    reason,
                    gentle: false,
                };
            }
            match state {
                Some(state) => match from_app_update(Some(&state)) {
                    UpdateState::Idle => UpdateState::Failed {
                        reason: "업데이트 결과가 기록되지 않았습니다".to_string(),
                        gentle: false,
                    },
                    other => other,
                },
                None => UpdateState::Failed {
                    reason: "업데이트 상태 파일(app_update.json)을 읽지 못했습니다".to_string(),
                    gentle: false,
                },
            }
        }
        UpdateOutcome::TimedOut { state } => {
            if let Some(state) = state.as_ref().filter(|s| s.phase == AppUpdatePhase::Applying) {
                return UpdateState::Installing {
                    latest: state
                        .available
                        .as_ref()
                        .map(|release| release.version.clone())
                        .unwrap_or_else(|| fallback_current.to_string()),
                };
            }
            UpdateState::Failed {
                reason: "제한 시간 안에 끝나지 않았습니다 — 설치가 계속 진행 중일 수 있으니 잠시 후 다시 확인해 주세요".to_string(),
                gentle: true,
            }
        }
    }
}

/// Everything the overview tab paints for the update control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateButton {
    /// Stable id (`dashboard:update`).
    pub id: &'static str,
    /// Current state.
    pub state: UpdateState,
    /// Payload-free kind (animation).
    pub kind: UpdateKind,
    /// Text on the button.
    pub label: String,
    /// Small caption under the button.
    pub detail: String,
    /// State pill at the card's top right.
    pub badge: Badge,
    /// Button colour intent.
    pub tone: Tone,
    /// Caption colour intent.
    pub detail_tone: Tone,
    /// Whether a click does anything (off while checking/installing).
    pub enabled: bool,
    /// Whether the spinner ring turns.
    pub spinning: bool,
    /// Installed version this button is about.
    pub current_version: String,
}

/// Maps a state plus the installed version to the texts and colours the screen shows.
pub fn button_for(state: &UpdateState, current_version: &str) -> UpdateButton {
    let current = current_version.to_string();
    let (label, detail, badge, detail_tone, enabled, spinning) = match state {
        UpdateState::Idle => (
            "업데이트 확인".to_string(),
            format!("현재 v{current} · 눌러서 새 버전을 확인합니다"),
            Badge::new("확인 전", Tone::Neutral),
            Tone::Neutral,
            true,
            false,
        ),
        UpdateState::Checking => (
            "업데이트 확인 중…".to_string(),
            "새 버전을 확인하고 필요하면 설치합니다… (관리자 권한 승인 창이 뜨면 [예])".to_string(),
            Badge::new("확인 중", Tone::Accent),
            Tone::Accent,
            false,
            true,
        ),
        UpdateState::UpToDate { current } => (
            "최신 버전".to_string(),
            format!("v{current} 사용 중 · 최신 버전입니다"),
            Badge::new("최신", Tone::Good),
            Tone::Neutral,
            true,
            false,
        ),
        UpdateState::Available {
            current,
            latest,
            driver_changed,
        } => (
            format!("v{latest} 업데이트 설치"),
            if *driver_changed {
                format!(
                    "새 버전 v{latest} 사용 가능 (현재 v{current}) · 커널 드라이버 변경 포함 · 눌러서 설치"
                )
            } else {
                format!("새 버전 v{latest} 사용 가능 (현재 v{current}) · 눌러서 지금 설치")
            },
            Badge::new("새 버전", Tone::Accent),
            Tone::Neutral,
            true,
            false,
        ),
        UpdateState::Installing { latest } => (
            "설치를 시작했습니다".to_string(),
            format!("v{latest} 다운로드·설치 중 · 잠시 후 자동으로 다시 시작됩니다"),
            Badge::new("설치 중", Tone::Good),
            Tone::Neutral,
            false,
            false,
        ),
        UpdateState::Failed { reason, gentle } => (
            "다시 시도".to_string(),
            format!("{reason} · 눌러서 다시 시도"),
            Badge::new(
                if *gentle { "알림" } else { "확인 실패" },
                if *gentle { Tone::Warn } else { Tone::Bad },
            ),
            if *gentle { Tone::Warn } else { Tone::Bad },
            true,
            false,
        ),
    };
    UpdateButton {
        id: UPDATE_BUTTON_ID,
        state: state.clone(),
        kind: state.kind(),
        label,
        detail,
        badge,
        tone: state.tone(),
        detail_tone,
        enabled,
        spinning,
        current_version: current,
    }
}

/// One sentence for the window footer after a run ends.
pub fn status_line(state: &UpdateState) -> String {
    match state {
        UpdateState::Idle => "update: 확인 전".to_string(),
        UpdateState::Checking => "update: 확인 중…".to_string(),
        UpdateState::UpToDate { current } => format!("update: 최신 버전입니다 (v{current})"),
        UpdateState::Available { latest, .. } => format!("update: 새 버전 v{latest}"),
        UpdateState::Installing { latest } => {
            format!("update: v{latest} 설치를 시작했습니다")
        }
        UpdateState::Failed { reason, .. } => format!("update: {reason}"),
    }
}

// ---------------------------------------------------------------------------------------
// Spring / easing helpers (plain math, unit tested on Linux)
// ---------------------------------------------------------------------------------------

/// One step of an under-damped spring toward `target`.
///
/// Under-damped on purpose: a press overshoots a little and settles, which is the
/// "stretchy" feel the button is supposed to have. `dt` is clamped so a long frame (a
/// blocked window, a sleeping laptop) can never fling the value to infinity.
pub fn spring_step(value: f32, velocity: f32, target: f32, dt: f32) -> (f32, f32) {
    const STIFFNESS: f32 = 260.0;
    const DAMPING: f32 = 18.0;
    let dt = dt.clamp(0.0, 0.05);
    let accel = (target - value) * STIFFNESS - velocity * DAMPING;
    let velocity = velocity + accel * dt;
    (value + velocity * dt, velocity)
}

/// Frame-rate independent exponential approach (`rate` ≈ 1 / time constant in seconds).
pub fn approach(current: f32, target: f32, dt: f32, rate: f32) -> f32 {
    let t = 1.0 - (-dt.max(0.0) * rate).exp();
    current + (target - current) * t
}

// ---------------------------------------------------------------------------------------
// The Windows widget
// ---------------------------------------------------------------------------------------

/// Per-frame animation state of the button, owned by the dashboard window.
#[cfg(windows)]
pub struct UpdateAnim {
    last_frame: Option<std::time::Instant>,
    scale: f32,
    velocity: f32,
    hover: f32,
    spin_angle: f32,
    spin_velocity: f32,
    pulse: f32,
    tone_rgb: [f32; 3],
    tone_ready: bool,
    last_kind: Option<UpdateKind>,
    last_detail: String,
    detail_alpha: f32,
}

#[cfg(windows)]
impl Default for UpdateAnim {
    fn default() -> Self {
        Self {
            last_frame: None,
            scale: 1.0,
            velocity: 0.0,
            hover: 0.0,
            spin_angle: 0.0,
            spin_velocity: 0.0,
            pulse: 0.0,
            tone_rgb: [0.0; 3],
            tone_ready: false,
            last_kind: None,
            last_detail: String::new(),
            detail_alpha: 1.0,
        }
    }
}

/// Draws the update card (title, pill button, caption); `true` when the button was clicked.
#[cfg(windows)]
pub fn draw(ui: &mut eframe::egui::Ui, button: &UpdateButton, anim: &mut UpdateAnim) -> bool {
    use eframe::egui::{self, Align2, FontId, Frame, Margin, Pos2, RichText, Sense, Stroke};

    use super::{mix, rgb, theme};

    let mut clicked = false;
    Frame::none()
        .fill(rgb(theme::CARD))
        .stroke(Stroke::new(
            1.0_f32,
            mix(theme::LINE, theme::ACCENT_DEEP, 0.45),
        ))
        .rounding(6.0)
        .inner_margin(Margin::same(12.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("프로그램 업데이트")
                        .size(12.5)
                        .color(rgb(theme::TEXT)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    super::badge(ui, &button.badge);
                });
            });
            ui.add_space(8.0);
            clicked = anim.draw_button(ui, button);
            ui.add_space(5.0);
            // The caption fades and rises in when the sentence changes, so a state change is
            // felt as well as read.
            let (caption_rect, _) =
                ui.allocate_exact_size(egui::vec2(ui.available_width(), 16.0), Sense::hover());
            let alpha = anim.detail_alpha.clamp(0.0, 1.0);
            ui.painter().text(
                Pos2::new(
                    caption_rect.left(),
                    caption_rect.center().y + (1.0 - alpha) * 3.0,
                ),
                Align2::LEFT_CENTER,
                &button.detail,
                FontId::proportional(11.5),
                rgb(button.detail_tone.rgb()).gamma_multiply(alpha),
            );
        });
    ui.add_space(8.0);
    clicked
}

#[cfg(windows)]
impl UpdateAnim {
    fn draw_button(&mut self, ui: &mut eframe::egui::Ui, button: &UpdateButton) -> bool {
        use std::f32::consts::TAU;

        use eframe::egui::{
            Align2, Color32, CursorIcon, FontId, Pos2, Rect, Rounding, Sense, Stroke, Vec2,
        };

        use super::{mix, rgb, theme};

        let now = std::time::Instant::now();
        let dt = self
            .last_frame
            .map(|then| (now - then).as_secs_f32())
            .unwrap_or(0.016)
            .clamp(0.0, 0.05);
        self.last_frame = Some(now);

        let font_size = 14.5_f32;
        let icon = 24.0_f32;
        let pad = 16.0_f32;
        let gap = 8.0_f32;
        let height = 48.0_f32;
        let label_width = ui
            .painter()
            .layout_no_wrap(
                button.label.clone(),
                FontId::proportional(font_size),
                Color32::WHITE,
            )
            .size()
            .x;
        let width = (label_width + icon + gap + pad * 2.0).max(210.0);

        let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
        let response = if button.enabled {
            response.on_hover_cursor(CursorIcon::PointingHand)
        } else {
            response
        };
        let hovered = button.enabled && response.hovered();
        let pressed = button.enabled && response.is_pointer_button_down_on();
        let clicked = button.enabled && response.clicked();

        // --- animation targets -----------------------------------------------------------
        let target_hover = if hovered { 1.0 } else { 0.0 };
        self.hover = approach(self.hover, target_hover, dt, 16.0);
        let target_scale = if pressed {
            0.94
        } else if hovered {
            1.035
        } else {
            1.0
        };
        let (scale, velocity) = spring_step(self.scale, self.velocity, target_scale, dt);
        self.scale = scale;
        self.velocity = velocity;

        let (tr, tg, tb) = button.tone.rgb();
        let target_rgb = [f32::from(tr), f32::from(tg), f32::from(tb)];
        if !self.tone_ready {
            self.tone_rgb = target_rgb;
            self.tone_ready = true;
        }
        for channel in 0..3 {
            self.tone_rgb[channel] = approach(self.tone_rgb[channel], target_rgb[channel], dt, 7.0);
        }
        let tone = (
            self.tone_rgb[0].round().clamp(0.0, 255.0) as u8,
            self.tone_rgb[1].round().clamp(0.0, 255.0) as u8,
            self.tone_rgb[2].round().clamp(0.0, 255.0) as u8,
        );

        // Spinner speeds up when checking starts and coasts down when it ends.
        let target_spin = if button.spinning { 9.0 } else { 0.0 };
        self.spin_velocity = approach(
            self.spin_velocity,
            target_spin,
            dt,
            if button.spinning { 7.0 } else { 5.0 },
        );
        self.spin_angle = (self.spin_angle + self.spin_velocity * dt) % TAU;

        // A green state lands with a glow pulse and a small bounce.
        if self.last_kind != Some(button.kind) {
            let was_good = matches!(
                self.last_kind,
                Some(UpdateKind::UpToDate) | Some(UpdateKind::Installing)
            );
            let now_good = matches!(button.kind, UpdateKind::UpToDate | UpdateKind::Installing);
            if now_good && !was_good {
                self.pulse = 1.0;
                self.velocity += 4.0;
            }
            self.last_kind = Some(button.kind);
        }
        self.pulse = (self.pulse - dt / 0.75).max(0.0);

        if button.detail != self.last_detail {
            self.last_detail = button.detail.clone();
            self.detail_alpha = 0.0;
        }
        self.detail_alpha = approach(self.detail_alpha, 1.0, dt, 14.0);

        // --- paint -----------------------------------------------------------------------
        let painter = ui.painter();
        let tone_color = rgb(tone);
        let center = rect.center();
        let scaled = Rect::from_center_size(center, rect.size() * self.scale);
        let rounding = Rounding::same((height * 0.5 * self.scale).min(26.0));
        let outer = Rounding::same((height * 0.5 * self.scale).min(26.0) + 3.0);

        // Soft neon glow: a halo that lifts on hover and flashes on a green landing.
        let glow = 0.10 + 0.14 * self.hover + 0.40 * self.pulse;
        painter.rect_filled(
            scaled.expand(2.0 + 4.0 * self.hover + 12.0 * self.pulse),
            outer,
            tone_color.gamma_multiply(glow * 0.55),
        );
        // Body + hairline accent.
        let fill = mix(
            theme::CARD,
            tone,
            0.16 + 0.10 * self.hover + 0.10 * self.pulse,
        );
        painter.rect_filled(scaled, rounding, fill);
        painter.rect_stroke(
            scaled,
            rounding,
            Stroke::new(1.5 + 0.5 * self.hover, tone_color),
        );

        // --- icon ------------------------------------------------------------------------
        let icon_center = Pos2::new(scaled.left() + (pad + icon * 0.5) * self.scale, center.y);
        let r = 8.5 * self.scale;
        painter.circle_filled(
            icon_center,
            r + 3.5 * self.scale,
            tone_color.gamma_multiply(0.16),
        );
        let icon_stroke = Stroke::new((2.1 * self.scale).max(1.4), tone_color);

        let spinning = button.spinning || self.spin_velocity > 0.05;
        if spinning {
            // Dim ring + bright comet arc whose brightness grows toward the tip.
            painter.circle_stroke(
                icon_center,
                r,
                Stroke::new((2.0 * self.scale).max(1.4), tone_color.gamma_multiply(0.22)),
            );
            let segments = 28usize;
            let span = 1.95_f32;
            let start = self.spin_angle;
            let point = |t: f32| {
                let a = start + span * t;
                Pos2::new(icon_center.x + r * a.cos(), icon_center.y + r * a.sin())
            };
            for i in 0..segments {
                let t = (i as f32 + 1.0) / segments as f32;
                let color = tone_color.gamma_multiply(0.15 + 0.85 * t);
                painter.line_segment(
                    [point(i as f32 / segments as f32), point(t)],
                    Stroke::new((2.5 * self.scale).max(1.6), color),
                );
            }
            painter.circle_filled(point(1.0), 2.0 * self.scale, tone_color);
        } else {
            match button.kind {
                UpdateKind::UpToDate | UpdateKind::Installing => {
                    // A check mark drawn with lines (the fonts have no reliable glyph).
                    let p1 = Pos2::new(icon_center.x - 0.56 * r, icon_center.y + 0.06 * r);
                    let p2 = Pos2::new(icon_center.x - 0.14 * r, icon_center.y + 0.46 * r);
                    let p3 = Pos2::new(icon_center.x + 0.62 * r, icon_center.y - 0.42 * r);
                    painter.line_segment([p1, p2], icon_stroke);
                    painter.line_segment([p2, p3], icon_stroke);
                    if self.pulse > 0.0 {
                        painter.circle_stroke(
                            icon_center,
                            r + 4.0 * (1.0 - self.pulse) * self.scale,
                            Stroke::new(
                                (1.6 * self.scale).max(1.0),
                                tone_color.gamma_multiply(self.pulse * 0.8),
                            ),
                        );
                    }
                }
                UpdateKind::Failed => {
                    painter.circle_stroke(icon_center, r, icon_stroke);
                    painter.line_segment(
                        [
                            Pos2::new(icon_center.x, icon_center.y - 0.46 * r),
                            Pos2::new(icon_center.x, icon_center.y + 0.14 * r),
                        ],
                        Stroke::new((2.4 * self.scale).max(1.6), tone_color),
                    );
                    painter.circle_filled(
                        Pos2::new(icon_center.x, icon_center.y + 0.55 * r),
                        1.5 * self.scale,
                        tone_color,
                    );
                }
                UpdateKind::Available => {
                    // Down arrow into a tray: "install this release".
                    let bottom = Pos2::new(icon_center.x, icon_center.y + 0.24 * r);
                    painter.line_segment(
                        [Pos2::new(icon_center.x, icon_center.y - 0.65 * r), bottom],
                        icon_stroke,
                    );
                    painter.line_segment(
                        [
                            Pos2::new(icon_center.x - 0.44 * r, icon_center.y - 0.12 * r),
                            bottom,
                        ],
                        icon_stroke,
                    );
                    painter.line_segment(
                        [
                            Pos2::new(icon_center.x + 0.44 * r, icon_center.y - 0.12 * r),
                            bottom,
                        ],
                        icon_stroke,
                    );
                    painter.line_segment(
                        [
                            Pos2::new(icon_center.x - 0.58 * r, icon_center.y + 0.6 * r),
                            Pos2::new(icon_center.x + 0.58 * r, icon_center.y + 0.6 * r),
                        ],
                        icon_stroke,
                    );
                }
                UpdateKind::Idle | UpdateKind::Checking => {
                    // Circular refresh arrow: dim ring + bright 240° arc with an arrow head.
                    painter.circle_stroke(
                        icon_center,
                        r,
                        Stroke::new((1.6 * self.scale).max(1.0), tone_color.gamma_multiply(0.28)),
                    );
                    let start = -2.55_f32;
                    let end = 1.75_f32;
                    let mut points = Vec::with_capacity(25);
                    for i in 0..=24 {
                        let t = i as f32 / 24.0;
                        let a = start + (end - start) * t;
                        points.push(Pos2::new(
                            icon_center.x + r * a.cos(),
                            icon_center.y + r * a.sin(),
                        ));
                    }
                    let tip = *points.last().expect("arc has points");
                    painter.add(eframe::egui::Shape::line(
                        points,
                        Stroke::new((2.2 * self.scale).max(1.5), tone_color),
                    ));
                    let back = end + std::f32::consts::PI;
                    let head = 4.2 * self.scale;
                    for offset in [-0.55_f32, 0.55_f32] {
                        painter.line_segment(
                            [
                                tip,
                                Pos2::new(
                                    tip.x + head * (back + offset).cos(),
                                    tip.y + head * (back + offset).sin(),
                                ),
                            ],
                            Stroke::new((2.0 * self.scale).max(1.4), tone_color),
                        );
                    }
                }
            }
        }

        // --- label -----------------------------------------------------------------------
        let text_color = mix(tone, (255, 255, 255), 0.45);
        painter.text(
            Pos2::new(scaled.left() + (pad + icon + gap) * self.scale, center.y),
            Align2::LEFT_CENTER,
            &button.label,
            FontId::proportional(font_size * self.scale.max(0.85)),
            text_color,
        );

        // --- keep the animation alive while anything is still moving --------------------
        let tone_moving = (0..3)
            .map(|channel| (self.tone_rgb[channel] - target_rgb[channel]).abs())
            .sum::<f32>()
            > 1.0;
        let animating = (self.scale - target_scale).abs() > 0.001
            || self.velocity.abs() > 0.01
            || (self.hover - target_hover).abs() > 0.005
            || self.spin_velocity.abs() > 0.02
            || button.spinning
            || self.pulse > 0.0
            || self.detail_alpha < 0.999
            || tone_moving;
        if animating {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(16));
        }
        let _ = theme::BG;
        clicked
    }
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_core::upgrade::{AppUpdatePolicy, AvailableRelease, StagedRelease};

    fn app_state(phase: AppUpdatePhase, current: &str, release: Option<&str>) -> AppUpdateState {
        let mut state = AppUpdateState::idle(AppUpdatePolicy::Notify, current, 1_000);
        state.phase = phase;
        state.checked_at_ms = 1_000;
        state.available = release.map(|version| AvailableRelease {
            version: version.to_string(),
            driver_changed: false,
            msi_size: 12_345,
            published_at: 999,
            notes: Some("release notes".to_string()),
        });
        state
    }

    #[test]
    fn every_state_file_phase_maps_to_a_button_state() {
        assert_eq!(from_app_update(None), UpdateState::Idle);
        assert_eq!(
            from_app_update(Some(&app_state(AppUpdatePhase::Idle, "1.1.0", None))),
            UpdateState::Idle
        );
        assert_eq!(
            from_app_update(Some(&app_state(AppUpdatePhase::UpToDate, "1.1.0", None))),
            UpdateState::UpToDate {
                current: "1.1.0".to_string()
            }
        );
        assert_eq!(
            from_app_update(Some(&app_state(
                AppUpdatePhase::Available,
                "1.1.0",
                Some("1.2.0")
            ))),
            UpdateState::Available {
                current: "1.1.0".to_string(),
                latest: "1.2.0".to_string(),
                driver_changed: false,
            }
        );
        assert_eq!(
            from_app_update(Some(&app_state(
                AppUpdatePhase::Staged,
                "1.1.0",
                Some("1.2.0")
            ))),
            UpdateState::Available {
                current: "1.1.0".to_string(),
                latest: "1.2.0".to_string(),
                driver_changed: false,
            }
        );
        assert_eq!(
            from_app_update(Some(&app_state(
                AppUpdatePhase::Applying,
                "1.1.0",
                Some("1.2.0")
            ))),
            UpdateState::Installing {
                latest: "1.2.0".to_string()
            }
        );
        let mut failed = app_state(AppUpdatePhase::Failed, "1.1.0", None);
        failed.detail = Some("check failed: dns".to_string());
        assert_eq!(
            from_app_update(Some(&failed)),
            UpdateState::Failed {
                reason: "check failed: dns".to_string(),
                gentle: false,
            }
        );
        // A phase that names a release but carries none is not a release.
        assert_eq!(
            from_app_update(Some(&app_state(AppUpdatePhase::Available, "1.1.0", None))),
            UpdateState::Idle
        );
    }

    #[test]
    fn the_three_basic_texts_are_what_the_customer_asked_for() {
        let idle = button_for(&UpdateState::Idle, "1.1.0");
        assert_eq!(idle.label, "업데이트 확인");
        assert!(idle.detail.contains("v1.1.0"), "{}", idle.detail);
        assert!(idle.enabled && !idle.spinning);
        assert_eq!(idle.tone, Tone::Accent);

        let checking = button_for(&UpdateState::Checking, "1.1.0");
        assert!(checking.spinning, "checking shows the spinner");
        assert!(!checking.enabled, "a second press while running is ignored");
        assert!(checking.label.contains("확인 중"), "{}", checking.label);
        assert_eq!(checking.tone, Tone::Accent);
        assert_eq!(checking.state.wire_name(), "checking");

        let latest = button_for(
            &UpdateState::UpToDate {
                current: "1.1.0".to_string(),
            },
            "1.1.0",
        );
        assert_eq!(latest.label, "최신 버전");
        assert_eq!(latest.detail, "v1.1.0 사용 중 · 최신 버전입니다");
        assert_eq!(latest.tone, Tone::Good, "up to date turns green");
        assert_eq!(latest.badge.tone, Tone::Good);
        assert!(latest.enabled && !latest.spinning);
    }

    #[test]
    fn a_new_release_offers_install_and_mentions_the_driver_when_it_changes() {
        let available = button_for(
            &UpdateState::Available {
                current: "1.1.0".to_string(),
                latest: "1.2.0".to_string(),
                driver_changed: true,
            },
            "1.1.0",
        );
        assert!(available.label.contains("1.2.0"), "{}", available.label);
        assert!(available.detail.contains("v1.1.0"), "{}", available.detail);
        assert!(available.detail.contains("v1.2.0"), "{}", available.detail);
        assert!(
            available.detail.contains("드라이버"),
            "{}",
            available.detail
        );
        assert!(available.detail.contains("설치"), "{}", available.detail);
        assert_eq!(available.tone, Tone::Accent);
        assert!(available.enabled && !available.spinning);

        let installing = button_for(
            &UpdateState::Installing {
                latest: "1.2.0".to_string(),
            },
            "1.1.0",
        );
        assert_eq!(installing.tone, Tone::Good, "a started install is green");
        assert_eq!(installing.badge.tone, Tone::Good);
        assert!(
            installing.detail.contains("v1.2.0"),
            "{}",
            installing.detail
        );
        assert!(
            installing.detail.contains("다운로드·설치 중"),
            "{}",
            installing.detail
        );
        assert!(
            installing.detail.contains("다시 시작"),
            "{}",
            installing.detail
        );
        assert!(!installing.enabled, "the installer is already running");
    }

    #[test]
    fn failures_are_red_or_orange_and_can_be_retried() {
        let failed = button_for(
            &UpdateState::Failed {
                reason: "check failed: timeout".to_string(),
                gentle: false,
            },
            "1.1.0",
        );
        assert_eq!(failed.label, "다시 시도");
        assert_eq!(failed.tone, Tone::Bad);
        assert_eq!(failed.badge.tone, Tone::Bad);
        assert!(failed.detail.contains("check failed: timeout"));
        assert!(failed.detail.contains("다시 시도"));
        assert!(failed.enabled && !failed.spinning);

        let gentle = button_for(
            &UpdateState::Failed {
                reason: "관리자 권한 승인을 취소했습니다".to_string(),
                gentle: true,
            },
            "1.1.0",
        );
        assert_eq!(gentle.tone, Tone::Warn, "a declined UAC prompt is orange");
        assert!(gentle.enabled, "the user can try again");
    }

    #[test]
    fn the_elevated_args_match_the_tray_menu_and_quote_as_plain_words() {
        // Same command the tray menu's `app_update_install` sends.
        assert_eq!(
            launch_args(AppUpdatePolicy::Notify).expect("notify checks"),
            vec!["--app-update-check", "--app-update-apply"]
        );
        assert_eq!(
            launch_args(AppUpdatePolicy::Auto).expect("auto checks"),
            vec!["--app-update-check", "--app-update-apply"]
        );
        assert_eq!(
            launch_args(AppUpdatePolicy::Off),
            None,
            "off does not pop a UAC prompt"
        );
        // Through the elevator's quoting: two plain switches, nothing to escape.
        let args = launch_args(AppUpdatePolicy::Notify).expect("args");
        assert_eq!(
            crate::elevate::quote_parameters(&args),
            "--app-update-check --app-update-apply"
        );
    }

    #[test]
    fn an_up_to_date_check_resolves_green_from_the_state_file() {
        let outcome = UpdateOutcome::Finished {
            exit_code: 0,
            state: Some(app_state(AppUpdatePhase::UpToDate, "1.1.0", None)),
        };
        assert_eq!(
            resolve_outcome("1.1.0", outcome),
            UpdateState::UpToDate {
                current: "1.1.0".to_string()
            }
        );
    }

    #[test]
    fn a_started_installer_resolves_green_with_its_version() {
        let outcome = UpdateOutcome::Finished {
            exit_code: 0,
            state: Some(app_state(AppUpdatePhase::Applying, "1.1.0", Some("1.2.0"))),
        };
        assert_eq!(
            resolve_outcome("1.1.0", outcome),
            UpdateState::Installing {
                latest: "1.2.0".to_string()
            }
        );
        // A timeout that already wrote `applying` is a started install, not a failure.
        let timed_out = UpdateOutcome::TimedOut {
            state: Some(app_state(AppUpdatePhase::Applying, "1.1.0", Some("1.2.0"))),
        };
        assert_eq!(
            resolve_outcome("1.1.0", timed_out),
            UpdateState::Installing {
                latest: "1.2.0".to_string()
            }
        );
    }

    #[test]
    fn a_non_zero_exit_or_missing_state_is_a_red_failure_with_its_reason() {
        let mut failed = app_state(AppUpdatePhase::Failed, "1.1.0", None);
        failed.detail = Some("stage failed: sha256 mismatch".to_string());
        let outcome = UpdateOutcome::Finished {
            exit_code: 1,
            state: Some(failed),
        };
        assert_eq!(
            resolve_outcome("1.1.0", outcome),
            UpdateState::Failed {
                reason: "stage failed: sha256 mismatch".to_string(),
                gentle: false,
            }
        );

        let no_state = UpdateOutcome::Finished {
            exit_code: 1,
            state: None,
        };
        match resolve_outcome("1.1.0", no_state) {
            UpdateState::Failed { reason, gentle } => {
                assert!(reason.contains("종료 코드 1"), "{reason}");
                assert!(!gentle);
            }
            other => panic!("expected Failed, got {other:?}"),
        }

        // Exit 0 with nothing written is still not a success: the state file is the proof.
        let silent = UpdateOutcome::Finished {
            exit_code: 0,
            state: None,
        };
        match resolve_outcome("1.1.0", silent) {
            UpdateState::Failed { reason, gentle } => {
                assert!(reason.contains("app_update.json"), "{reason}");
                assert!(!gentle);
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn a_declined_prompt_or_updates_off_is_an_orange_notice_not_an_error() {
        match resolve_outcome("1.1.0", UpdateOutcome::Declined) {
            UpdateState::Failed { reason, gentle } => {
                assert!(gentle);
                assert!(reason.contains("취소"), "{reason}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        match resolve_outcome("1.1.0", UpdateOutcome::PolicyOff) {
            UpdateState::Failed { reason, gentle } => {
                assert!(gentle);
                assert!(reason.contains("사용 안 함"), "{reason}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        match resolve_outcome(
            "1.1.0",
            UpdateOutcome::LaunchFailed("cannot locate blackwall-svc.exe".to_string()),
        ) {
            UpdateState::Failed { reason, gentle } => {
                assert!(!gentle);
                assert!(reason.contains("blackwall-svc.exe"), "{reason}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        match resolve_outcome("1.1.0", UpdateOutcome::TimedOut { state: None }) {
            UpdateState::Failed { gentle, .. } => assert!(gentle),
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn a_staged_state_read_after_exit_is_offered_for_install() {
        let mut staged = app_state(AppUpdatePhase::Staged, "1.1.0", Some("1.2.0"));
        staged.staged = Some(StagedRelease {
            version: "1.2.0".to_string(),
            path: r"C:\ProgramData\BlackWall\Staging\app\1.2.0\BlackWall.msi".to_string(),
            sha256: "ab".repeat(32),
            size: 12_345,
            staged_at_ms: 1_000,
        });
        let outcome = UpdateOutcome::Finished {
            exit_code: 0,
            state: Some(staged),
        };
        match resolve_outcome("1.1.0", outcome) {
            UpdateState::Available {
                current, latest, ..
            } => {
                assert_eq!(current, "1.1.0");
                assert_eq!(latest, "1.2.0");
            }
            other => panic!("expected Available, got {other:?}"),
        }
    }

    #[test]
    fn the_tone_rules_keep_green_for_done_and_warn_for_notices() {
        assert_eq!(UpdateState::Idle.tone(), Tone::Accent);
        assert_eq!(UpdateState::Checking.tone(), Tone::Accent);
        assert_eq!(
            UpdateState::UpToDate {
                current: "1.0.0".into()
            }
            .tone(),
            Tone::Good
        );
        assert_eq!(
            UpdateState::Installing {
                latest: "1.0.0".into()
            }
            .tone(),
            Tone::Good
        );
        assert_eq!(
            UpdateState::Failed {
                reason: "x".into(),
                gentle: false
            }
            .tone(),
            Tone::Bad
        );
        assert_eq!(
            UpdateState::Failed {
                reason: "x".into(),
                gentle: true
            }
            .tone(),
            Tone::Warn
        );
        assert_eq!(UpdateState::Idle.kind(), UpdateKind::Idle);
        assert_eq!(UpdateState::Idle.wire_name(), "idle");
    }

    #[test]
    fn the_current_version_prefers_the_update_file_then_the_service_then_this_build() {
        let mut state = TrayState::disconnected("test");
        assert_eq!(current_version(&state), env!("CARGO_PKG_VERSION"));
        state.app_update = Some(app_state(AppUpdatePhase::UpToDate, "9.9.9", None));
        assert_eq!(current_version(&state), "9.9.9");
    }

    #[test]
    fn the_footer_line_names_what_happened() {
        assert!(status_line(&UpdateState::UpToDate {
            current: "1.1.0".into()
        })
        .contains("최신 버전"));
        assert!(status_line(&UpdateState::Installing {
            latest: "1.2.0".into()
        })
        .contains("1.2.0"));
        assert!(status_line(&UpdateState::Failed {
            reason: "boom".into(),
            gentle: false
        })
        .contains("boom"));
    }

    #[test]
    fn the_spring_overshoots_and_settles_instead_of_snapping() {
        // From rest toward a hover scale: an under-damped spring passes the target once and
        // then comes back to it — the "stretchy" feel — and it settles within two seconds.
        let target = 1.035_f32;
        let (mut value, mut velocity) = (1.0_f32, 0.0_f32);
        let mut peak: f32 = value;
        for _ in 0..120 {
            let (next, next_velocity) = spring_step(value, velocity, target, 1.0 / 60.0);
            value = next;
            velocity = next_velocity;
            peak = peak.max(value);
        }
        assert!(peak > target + 0.0005, "expected an overshoot, peak={peak}");
        assert!((value - target).abs() < 0.001, "did not settle: {value}");
        // A long frame is clamped instead of exploding.
        let (clamped, _) = spring_step(1.0, 0.0, target, 10.0);
        assert!(
            clamped.is_finite() && (clamped - 1.0).abs() < 0.5,
            "{clamped}"
        );
    }

    #[test]
    fn the_approach_is_frame_rate_independent_and_converges() {
        let mut slow = 0.0_f32;
        for _ in 0..60 {
            slow = approach(slow, 1.0, 1.0 / 60.0, 12.0);
        }
        let fast = (0..30).fold(0.0_f32, |value, _| approach(value, 1.0, 1.0 / 30.0, 12.0));
        assert!((slow - 1.0).abs() < 0.01, "{slow}");
        assert!((slow - fast).abs() < 0.01, "slow={slow} fast={fast}");
        assert_eq!(approach(0.5, 1.0, 0.0, 12.0), 0.5);
    }
}
