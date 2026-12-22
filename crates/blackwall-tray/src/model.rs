//! Platform-independent tray model: shield state, tooltip, context menu, icon pixels.
//!
//! Some helpers here (the icon pixels, the tooltip) are consumed only by the Windows
//! layer; they still compile and are unit tested on Linux, so this module opts out of the
//! "unused on this platform" warning instead of hiding them behind `cfg`.
//!
//! Everything the Win32 layer needs is computed here from a [`StatusSnapshot`] polled out
//! of the service, so the menu the user actually sees is verified on Linux:
//!
//! * which shield colour the icon shows (green / amber / red, TDD 3.4.A),
//! * the status line and the "recent freeze" line,
//! * the exact menu items, their ids and whether they are enabled,
//! * the command a clicked id maps to ([`Command`]).
//!
//! The Win32 module (`tray_win`) only pushes those strings into `muda` menu items and
//! draws the RGBA buffer [`render_icon_rgba`] returns. No GUI context is kept while idle.

#![allow(dead_code)]

use blackwall_core::ipc::{FrozenProcess, StatusSnapshot, UserAction};
use blackwall_core::upgrade::{AppUpdateState, AvailableRelease};

/// Shield colour of the tray icon (TDD 3.4.A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShieldColor {
    /// Protection is running, nothing is frozen.
    Green,
    /// A process is frozen and waiting for a decision.
    Red,
    /// Host-wide isolation is active, or the service cannot be reached.
    Amber,
}

impl ShieldColor {
    /// Stable name used in logs and in the headless menu dump.
    pub const fn name(self) -> &'static str {
        match self {
            ShieldColor::Green => "green",
            ShieldColor::Amber => "amber",
            ShieldColor::Red => "red",
        }
    }

    /// Base colour of the data wall (the status colour).
    const fn rgb(self) -> (u8, u8, u8) {
        match self {
            ShieldColor::Green => (46, 245, 150),
            ShieldColor::Red => (255, 58, 92),
            ShieldColor::Amber => (255, 176, 32),
        }
    }
}

/// Icon edge length in pixels (16×16 is the Windows notification-area size).
pub const ICON_SIZE: u32 = 16;

/// The icon's tile background — pitch black (`#05050A`).
const TILE_FILL: (u8, u8, u8) = (5, 5, 10);
/// The icon's tile frame — deep crimson (`#C80D1F`).
const TILE_EDGE: (u8, u8, u8) = (200, 13, 31);

/// Renders the BlackWall tray icon as RGBA bytes for `tray_icon::Icon::from_rgba`.
///
/// Redesign (2026-12-21): a chamfered near-black tile framed in deep crimson holds a sharp
/// crimson data wall — five vertical slats of different heights, the centre spire tallest
/// and lit hot — painted in the shield colour: neon emerald when the host is protected,
/// amber when isolated or unreachable, hot red when a process is frozen. No image asset, no
/// decoder, and the buffer is 1 KiB, so the icon cannot be what pushes the process over its
/// RAM budget.
pub fn render_icon_rgba(color: ShieldColor) -> Vec<u8> {
    let base = color.rgb();
    let hot = lighten(base, 0.45);
    let mut buffer = vec![0u8; (ICON_SIZE * ICON_SIZE * 4) as usize];

    for y in 0..ICON_SIZE as i32 {
        for x in 0..ICON_SIZE as i32 {
            let Some(pixel) = icon_pixel(x, y, base, hot) else {
                continue;
            };
            let index = ((y as u32 * ICON_SIZE + x as u32) * 4) as usize;
            buffer[index..index + 4].copy_from_slice(&pixel);
        }
    }

    buffer
}

/// One pixel of the tray icon, or `None` for transparent.
fn icon_pixel(x: i32, y: i32, base: (u8, u8, u8), hot: (u8, u8, u8)) -> Option<[u8; 4]> {
    let inside = (1..=14).contains(&x) && (1..=14).contains(&y);
    // Chamfer the four corners of the tile.
    let cut_corner = (x == 1 || x == 14) && (y == 1 || y == 14);
    if !inside || cut_corner {
        return None;
    }
    if x == 1 || x == 14 || y == 1 || y == 14 {
        return Some([TILE_EDGE.0, TILE_EDGE.1, TILE_EDGE.2, 255]);
    }
    // The data wall: five vertical slats with one-pixel gaps, tallest in the centre.
    let slat_top = match x {
        4 => Some(9),
        6 => Some(6),
        8 => Some(3),
        10 => Some(7),
        12 => Some(10),
        _ => None,
    };
    if let Some(top) = slat_top {
        if (top..=12).contains(&y) {
            let color = if x == 8 && y <= 5 { hot } else { base };
            return Some([color.0, color.1, color.2, 255]);
        }
    }
    // The base line the slats rise from.
    if y == 13 && (3..=12).contains(&x) {
        return Some([base.0, base.1, base.2, 255]);
    }
    // A faint spark above the centre spire.
    if x == 8 && y == 2 {
        return Some([base.0, base.1, base.2, 140]);
    }
    Some([TILE_FILL.0, TILE_FILL.1, TILE_FILL.2, 255])
}

/// Blends a colour toward white (`t = 0` → unchanged, `t = 1` → white).
fn lighten((red, green, blue): (u8, u8, u8), t: f32) -> (u8, u8, u8) {
    let mix = |channel: u8| (f32::from(channel) + (255.0 - f32::from(channel)) * t) as u8;
    (mix(red), mix(green), mix(blue))
}

/// Everything the tray currently knows about the service.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrayState {
    /// `true` when the last status poll succeeded.
    pub connected: bool,
    /// Latest status snapshot.
    pub status: Option<StatusSnapshot>,
    /// Last transport error, cleared by a successful poll.
    pub last_error: Option<String>,
    /// Human-readable result of the last user action (`resume:4242:ok`).
    pub last_result: Option<String>,
    /// Program (MSI) update state, as the service last wrote it (`app_update.json`).
    ///
    /// Read from a file rather than from the status reply on purpose: the tray shows the
    /// update while the service is *down* — which is exactly what an upgrade in progress
    /// looks like — and a status reply cannot say anything then.
    pub app_update: Option<AppUpdateState>,
}

impl TrayState {
    /// State before the first successful poll.
    pub fn disconnected(error: impl Into<String>) -> Self {
        Self {
            connected: false,
            status: None,
            last_error: Some(error.into()),
            last_result: None,
            app_update: None,
        }
    }

    /// Attaches the program-update state the tray read from disk.
    pub fn with_app_update(mut self, update: Option<AppUpdateState>) -> Self {
        self.app_update = update;
        self
    }

    /// The release the user could install right now, if any.
    ///
    /// `Applying` is excluded: the installer is already running and the row would be a second
    /// press on a button that has been pressed.
    pub fn update_available(&self) -> Option<&AvailableRelease> {
        let update = self.app_update.as_ref()?;
        if matches!(
            update.phase,
            blackwall_core::upgrade::AppUpdatePhase::Applying
        ) {
            return None;
        }
        update.available.as_ref()
    }

    /// Menu/tray label for the update, in Korean, when there is one.
    pub fn update_label_ko(&self) -> Option<String> {
        let release = self.update_available()?;
        let driver = if release.driver_changed {
            " · 드라이버 변경"
        } else {
            ""
        };
        Some(format!("[새 버전 {} 설치]{driver}", release.version))
    }

    /// One line for the status area: the update headline, or `None`.
    pub fn update_line_ko(&self) -> Option<String> {
        self.app_update.as_ref().map(|update| update.headline_ko())
    }

    /// Records a successful poll.
    pub fn apply_status(&mut self, status: StatusSnapshot) {
        self.connected = true;
        self.last_error = None;
        self.status = Some(status);
    }

    /// Records a failed poll; the previous snapshot is kept so the menu does not flicker
    /// back to "unknown" on one missed poll.
    pub fn apply_error(&mut self, error: impl Into<String>) {
        self.connected = false;
        self.last_error = Some(error.into());
    }

    /// Shield colour for the current state.
    pub fn shield(&self) -> ShieldColor {
        if !self.connected {
            return ShieldColor::Amber;
        }
        let Some(status) = &self.status else {
            return ShieldColor::Amber;
        };
        if !status.frozen_processes.is_empty() {
            return ShieldColor::Red;
        }
        // `protected: false` is the pipe server's placeholder: no runtime vouches for it.
        if status.host_isolated || !status.protected {
            return ShieldColor::Amber;
        }
        ShieldColor::Green
    }

    /// Number of entries the user still has to decide about (frozen or network-blocked).
    pub fn frozen_count(&self) -> usize {
        self.status
            .as_ref()
            .map(|status| status.frozen_processes.len())
            .unwrap_or(0)
    }

    /// Entries whose process is really suspended.
    pub fn suspended_count(&self) -> usize {
        self.status
            .as_ref()
            .map(|status| {
                status
                    .frozen_processes
                    .iter()
                    .filter(|process| process.suspended)
                    .count()
            })
            .unwrap_or(0)
    }

    /// Entries whose suspend failed and whose WFP network block is the only containment
    /// (issue #35).
    pub fn network_blocked_count(&self) -> usize {
        self.frozen_count().saturating_sub(self.suspended_count())
    }

    /// Most recent freeze (the service lists them oldest first).
    pub fn recent_freeze(&self) -> Option<&FrozenProcess> {
        self.status
            .as_ref()
            .and_then(|status| status.frozen_processes.last())
    }

    /// `true` when host-wide isolation is active.
    pub fn host_isolated(&self) -> bool {
        self.status
            .as_ref()
            .map(|status| status.host_isolated)
            .unwrap_or(false)
    }

    /// `true` when the service answered but does not report itself as protecting.
    pub fn reports_unprotected(&self) -> bool {
        self.status
            .as_ref()
            .map(|status| !status.protected)
            .unwrap_or(false)
    }

    /// One-line status shown at the top of the menu and in the tooltip.
    pub fn status_line(&self) -> String {
        if !self.connected {
            return format!(
                "서비스 연결 끊김: {}",
                self.last_error.as_deref().unwrap_or("알 수 없음")
            );
        }
        let total = self.frozen_count();
        let suspended = self.suspended_count();
        let blocked = self.network_blocked_count();
        let mut line = if total == 0 && self.reports_unprotected() {
            // `protected: false` is the pipe server's placeholder answer, not a guarded host.
            "보호 확인 안 됨 — 서비스가 보호를 보고하지 않음".to_string()
        } else if total == 0 {
            "보호 중 · 동결 0건".to_string()
        } else if blocked == 0 {
            format!("위협 감지 — {suspended}건 동결")
        } else if suspended == 0 {
            // Issue #35: the process was not frozen; its outbound traffic is blocked instead.
            format!("위협 감지 — {blocked}건 네트워크 차단(동결 실패)")
        } else {
            format!("위협 감지 — {suspended}건 동결 · {blocked}건 네트워크 차단")
        };
        if self.host_isolated() {
            line.push_str(" · 호스트 격리 중");
        }
        if let Some(result) = &self.last_result {
            line.push_str(" · ");
            line.push_str(result);
        }
        line
    }

    /// Tooltip for the notification-area icon (kept under the 127-character limit).
    pub fn tooltip(&self) -> String {
        let line = format!("BlackWall — {}", self.status_line());
        if line.chars().count() <= 120 {
            return line;
        }
        line.chars().take(117).collect::<String>() + "..."
    }
}

/// Menu item ids. Stable strings: the CI smoke script greps for them.
pub const ID_STATUS: &str = "status";
/// Id of the "recent freeze" row.
pub const ID_RECENT_ALERT: &str = "recent_alert";
/// Prefix of the "false positive: resume" row.
pub const ID_RESUME_PREFIX: &str = "resume:";
/// Prefix of the "terminate process" row.
pub const ID_TERMINATE_PREFIX: &str = "terminate:";
/// Stable id of the resume row as the Win32 menu holds it.
///
/// `muda` fixes an item's id at creation and offers no rename, so the window keeps these
/// constant rows and resolves the PID from the current state when the row is clicked.
pub const ID_RESUME: &str = "resume";
/// Stable id of the terminate row in the Win32 menu.
pub const ID_TERMINATE: &str = "terminate";
/// Id of the host isolation toggle.
pub const ID_HOST_TOGGLE: &str = "host_toggle";
/// Id of the quit row.
/// Stable id of the "[보호 상태 열기]" row (on-demand dashboard).
pub const ID_OPEN_DASHBOARD: &str = "open_dashboard";

/// Id of the "install the new version" row (only present when one is available).
pub const ID_APP_UPDATE: &str = "app_update";

pub const ID_QUIT: &str = "quit";

/// One row of the context menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuItemModel {
    /// Stable id, `""` for a separator.
    pub id: String,
    /// Text the user sees.
    pub label: String,
    /// Whether the row can be clicked.
    pub enabled: bool,
    /// Draw a separator line above this row.
    pub separator_before: bool,
}

impl MenuItemModel {
    /// `true` for a separator row.
    pub fn is_separator(&self) -> bool {
        self.id.is_empty()
    }
}

/// The whole context menu.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MenuModel {
    /// Rows, top to bottom.
    pub items: Vec<MenuItemModel>,
}

impl MenuModel {
    /// Finds a row by id.
    pub fn item(&self, id: &str) -> Option<&MenuItemModel> {
        self.items.iter().find(|item| item.id == id)
    }

    /// Ids of every row, in order (tests and the menu dump).
    #[cfg(test)]
    pub fn ids(&self) -> Vec<&str> {
        self.items.iter().map(|item| item.id.as_str()).collect()
    }

    /// Machine-readable dump used by `blackwall-tray --print-menu` and by the smoke test.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        for item in &self.items {
            if item.is_separator() {
                out.push_str("separator\n");
                continue;
            }
            out.push_str(&format!(
                "id={} enabled={} label={}\n",
                item.id, item.enabled, item.label
            ));
        }
        out
    }
}

/// Builds the context menu for `state`.
///
/// The freeze-specific rows carry the PID of the most recent freeze; the older freezes
/// stay in the status line and in `incident.json`, which keeps the menu short enough to
/// read at a glance.
pub fn build_menu(state: &TrayState) -> MenuModel {
    let mut items = Vec::with_capacity(8);

    items.push(MenuItemModel {
        id: ID_STATUS.to_string(),
        label: state.status_line(),
        enabled: false,
        separator_before: false,
    });

    let recent = match state.recent_freeze() {
        Some(process) if process.suspended => format!(
            "최근 동결: {} (PID {}, 점수 {})",
            image_name(&process.image_path),
            process.pid,
            process.score
        ),
        Some(process) => format!(
            "최근 차단(동결 실패): {} (PID {}, 점수 {})",
            image_name(&process.image_path),
            process.pid,
            process.score
        ),
        None => "최근 동결: 없음".to_string(),
    };
    items.push(MenuItemModel {
        id: ID_RECENT_ALERT.to_string(),
        label: recent,
        enabled: false,
        separator_before: false,
    });

    // The dashboard is the one row that does the heavy lifting: it is created on click and
    // dropped when its window closes (KH-003).
    items.push(MenuItemModel {
        id: ID_OPEN_DASHBOARD.to_string(),
        label: "[보호 상태 열기]".to_string(),
        enabled: true,
        separator_before: false,
    });

    match state.recent_freeze() {
        Some(process) => {
            // A process that was not suspended (issue #35) is released from its WFP block by
            // the same action; the label says what pressing it does to it.
            let resume_label = if process.suspended {
                "오탐: 재개"
            } else {
                "오탐: 격리 해제"
            };
            items.push(MenuItemModel {
                id: format!("{ID_RESUME_PREFIX}{}", process.pid),
                label: format!(
                    "[{resume_label}] {} (PID {})",
                    image_name(&process.image_path),
                    process.pid
                ),
                enabled: true,
                separator_before: true,
            });
            items.push(MenuItemModel {
                id: format!("{ID_TERMINATE_PREFIX}{}", process.pid),
                label: format!(
                    "[프로세스 종료] {} (PID {})",
                    image_name(&process.image_path),
                    process.pid
                ),
                enabled: true,
                separator_before: false,
            });
        }
        None => {
            items.push(MenuItemModel {
                id: format!("{ID_RESUME_PREFIX}0"),
                label: "[오탐: 재개]".to_string(),
                enabled: false,
                separator_before: true,
            });
            items.push(MenuItemModel {
                id: format!("{ID_TERMINATE_PREFIX}0"),
                label: "[프로세스 종료]".to_string(),
                enabled: false,
                separator_before: false,
            });
        }
    }

    items.push(MenuItemModel {
        id: ID_HOST_TOGGLE.to_string(),
        label: if state.host_isolated() {
            "[호스트 전체 격리 해제]".to_string()
        } else {
            "[호스트 전체 격리]".to_string()
        },
        enabled: state.connected,
        separator_before: true,
    });
    // Present only while a newer release is known: a permanent row that usually says
    // "no update" is a row a user learns to ignore.
    if let Some(label) = state.update_label_ko() {
        let version = state
            .update_available()
            .map(|release| release.version.clone())
            .unwrap_or_default();
        items.push(MenuItemModel {
            id: ID_APP_UPDATE.to_string(),
            label,
            enabled: !version.is_empty(),
            separator_before: true,
        });
    }

    items.push(MenuItemModel {
        id: ID_QUIT.to_string(),
        label: "[종료]".to_string(),
        enabled: true,
        separator_before: true,
    });

    MenuModel { items }
}

/// What clicking an id means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// "False positive: resume" (always together with the allowlist entry).
    Resume {
        /// Target process.
        pid: u32,
    },
    /// Terminate the frozen process.
    Terminate {
        /// Target process.
        pid: u32,
    },
    /// Toggle host-wide isolation to this state.
    SetHostIsolation {
        /// `true` to isolate, `false` to lift.
        isolate: bool,
    },
    /// Open the on-demand dashboard window (dropped when it closes).
    OpenDashboard,
    /// Install the newer version the service announced (`notify` policy, user's answer).
    AppUpdateInstall {
        /// Version the row showed (empty when unknown).
        version: String,
    },
    /// Exit the tray (the service keeps protecting).
    Quit,
    /// A display-only row or an unknown id: nothing to do.
    Ignored,
}

impl Command {
    /// IPC action for this command, when it has one.
    pub fn to_user_action(&self) -> Option<UserAction> {
        match self {
            Command::Resume { pid } => Some(UserAction::FalsePositiveResume {
                pid: *pid,
                add_to_whitelist: true,
                note: Some("tray: false positive resume".to_string()),
            }),
            Command::Terminate { pid } => Some(UserAction::Terminate {
                pid: *pid,
                group_id: Some(u64::from(*pid)),
            }),
            Command::SetHostIsolation { isolate } => Some(if *isolate {
                UserAction::HostIsolate {
                    reason: Some("tray: one-click host isolation".to_string()),
                }
            } else {
                UserAction::HostUnisolate
            }),
            Command::OpenDashboard
            | Command::Quit
            | Command::Ignored
            // Not an IPC action: the tray runs the elevated one-shot `blackwall-svc
            // --app-update-check --app-update-apply`, because installing needs a token that
            // can write Program Files and start `msiexec`.
            | Command::AppUpdateInstall { .. } => None,
        }
    }
}

/// Maps a clicked menu id to a [`Command`], using the current state for the host toggle
/// and for the PID of the stable resume/terminate rows.
pub fn command_for(id: &str, state: &TrayState) -> Command {
    if let Some(pid) = id.strip_prefix(ID_RESUME_PREFIX) {
        return match pid.parse::<u32>() {
            Ok(pid) if pid != 0 => Command::Resume { pid },
            _ => Command::Ignored,
        };
    }
    if let Some(pid) = id.strip_prefix(ID_TERMINATE_PREFIX) {
        return match pid.parse::<u32>() {
            Ok(pid) if pid != 0 => Command::Terminate { pid },
            _ => Command::Ignored,
        };
    }
    match id {
        // The Win32 menu keeps these two ids constant (muda cannot rename an item), so the
        // target is whatever was frozen most recently when the row was clicked.
        ID_RESUME => match state.recent_freeze() {
            Some(process) => Command::Resume { pid: process.pid },
            None => Command::Ignored,
        },
        ID_TERMINATE => match state.recent_freeze() {
            Some(process) => Command::Terminate { pid: process.pid },
            None => Command::Ignored,
        },
        ID_OPEN_DASHBOARD => Command::OpenDashboard,
        ID_APP_UPDATE => Command::AppUpdateInstall {
            version: state
                .update_available()
                .map(|release| release.version.clone())
                .unwrap_or_default(),
        },
        ID_HOST_TOGGLE => Command::SetHostIsolation {
            isolate: !state.host_isolated(),
        },
        ID_QUIT => Command::Quit,
        _ => Command::Ignored,
    }
}

/// File name of an image path, for the menu rows.
///
/// Both separators are accepted: the tray shows paths written by the service on Windows,
/// but the unit tests run on Linux, where `\` is not a separator.
pub(crate) fn image_name(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| path.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update_state(version: &str, driver_changed: bool, applying: bool) -> AppUpdateState {
        let mut state = AppUpdateState::idle(
            blackwall_core::upgrade::AppUpdatePolicy::Notify,
            "0.1.0",
            1_800_000_000_000,
        );
        state.phase = if applying {
            blackwall_core::upgrade::AppUpdatePhase::Applying
        } else {
            blackwall_core::upgrade::AppUpdatePhase::Available
        };
        state.available = Some(AvailableRelease {
            version: version.to_string(),
            driver_changed,
            msi_size: 31_000_000,
            published_at: 1_799_999_000,
            notes: None,
        });
        state
    }

    #[test]
    fn the_update_row_appears_only_while_a_release_is_waiting() {
        let mut state = TrayState::disconnected("test");
        assert!(state.update_label_ko().is_none());
        assert!(build_menu(&state).item(ID_APP_UPDATE).is_none());

        state = state.with_app_update(Some(update_state("0.2.0", false, false)));
        assert_eq!(
            state.update_label_ko().as_deref(),
            Some("[새 버전 0.2.0 설치]")
        );
        let menu = build_menu(&state);
        let row = menu.item(ID_APP_UPDATE).expect("update row");
        assert!(row.enabled);
        assert_eq!(row.label, "[새 버전 0.2.0 설치]");
        assert_eq!(
            command_for(ID_APP_UPDATE, &state),
            Command::AppUpdateInstall {
                version: "0.2.0".to_string()
            }
        );
        // The row is not an IPC action: installing needs elevation, not a pipe message.
        assert!(command_for(ID_APP_UPDATE, &state)
            .to_user_action()
            .is_none());

        // A driver change says so, because it is installed by hand.
        state = state.with_app_update(Some(update_state("0.3.0", true, false)));
        assert_eq!(
            state.update_label_ko().as_deref(),
            Some("[새 버전 0.3.0 설치] · 드라이버 변경")
        );

        // While the installer runs there is nothing to press.
        state = state.with_app_update(Some(update_state("0.3.0", false, true)));
        assert!(state.update_available().is_none());
        assert!(build_menu(&state).item(ID_APP_UPDATE).is_none());
    }

    fn frozen(pid: u32, score: u32) -> FrozenProcess {
        FrozenProcess {
            pid,
            group_id: u64::from(pid),
            image_path: format!(r"C:\BlackWallSandbox\sim_{pid}.exe"),
            score,
            frozen_at_ms: 1,
            dump_path: None,
            quarantine_dir: None,
            suspended: true,
        }
    }

    fn status(frozen: Vec<FrozenProcess>, host_isolated: bool) -> StatusSnapshot {
        StatusSnapshot {
            protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
            service_version: "0.1.0".to_string(),
            protected: true,
            host_isolated,
            uptime_secs: 10,
            frozen_processes: frozen,
            active_alerts: 0,
            watched_directories: vec![r"C:\BlackWallSandbox".to_string()],
            captured_at_ms: 1,
            frozen_truncated: 0,
        }
    }

    #[test]
    fn shield_is_green_when_idle_red_when_frozen_and_amber_when_isolated() {
        let mut state = TrayState::default();
        assert_eq!(state.shield(), ShieldColor::Amber, "not connected yet");

        state.apply_status(status(vec![], false));
        assert_eq!(state.shield(), ShieldColor::Green);

        state.apply_status(status(vec![frozen(4242, 100)], false));
        assert_eq!(state.shield(), ShieldColor::Red);

        state.apply_status(status(vec![], true));
        assert_eq!(state.shield(), ShieldColor::Amber);

        state.apply_error("pipe busy");
        assert_eq!(state.shield(), ShieldColor::Amber);
        assert!(!state.connected);
        // The last snapshot is kept so a single missed poll does not blank the menu.
        assert!(state.host_isolated());
    }

    #[test]
    fn menu_rows_are_ordered_and_carry_the_frozen_pid() {
        let mut state = TrayState::default();
        state.apply_status(status(vec![frozen(111, 100), frozen(4242, 120)], false));

        let menu = build_menu(&state);
        assert_eq!(
            menu.ids(),
            vec![
                ID_STATUS,
                ID_RECENT_ALERT,
                ID_OPEN_DASHBOARD,
                "resume:4242",
                "terminate:4242",
                ID_HOST_TOGGLE,
                ID_QUIT,
            ]
        );

        assert_eq!(
            menu.item(ID_STATUS).expect("status").label,
            "위협 감지 — 2건 동결"
        );
        let recent = &menu.item(ID_RECENT_ALERT).expect("recent").label;
        assert!(recent.contains("sim_4242.exe"), "{recent}");
        assert!(recent.contains("PID 4242"), "{recent}");

        let resume = menu.item("resume:4242").expect("resume");
        assert!(resume.enabled);
        assert!(resume.label.starts_with("[오탐: 재개]"), "{}", resume.label);
        assert!(resume.separator_before);
        assert!(menu.item("terminate:4242").expect("terminate").enabled);
        assert!(menu
            .item("terminate:4242")
            .expect("terminate")
            .label
            .starts_with("[프로세스 종료]"));

        // The status/recent rows are display-only.
        assert!(!menu.item(ID_STATUS).expect("status").enabled);
        assert!(!menu.item(ID_RECENT_ALERT).expect("recent").enabled);
    }

    #[test]
    fn without_a_freeze_the_action_rows_are_disabled_placeholders() {
        let mut state = TrayState::default();
        state.apply_status(status(vec![], false));
        let menu = build_menu(&state);

        assert_eq!(
            menu.item(ID_RECENT_ALERT).expect("recent").label,
            "최근 동결: 없음"
        );
        let resume = menu.item("resume:0").expect("placeholder resume");
        assert!(!resume.enabled);
        assert_eq!(resume.label, "[오탐: 재개]");
        assert!(!menu.item("terminate:0").expect("placeholder").enabled);
        assert!(menu.item(ID_HOST_TOGGLE).expect("host").enabled);
        assert_eq!(
            menu.item(ID_HOST_TOGGLE).expect("host").label,
            "[호스트 전체 격리]"
        );
    }

    #[test]
    fn the_host_toggle_reflects_and_flips_the_current_state() {
        let mut state = TrayState::default();
        state.apply_status(status(vec![], false));
        assert_eq!(
            command_for(ID_HOST_TOGGLE, &state),
            Command::SetHostIsolation { isolate: true }
        );

        state.apply_status(status(vec![], true));
        assert_eq!(
            build_menu(&state).item(ID_HOST_TOGGLE).expect("host").label,
            "[호스트 전체 격리 해제]"
        );
        assert_eq!(
            command_for(ID_HOST_TOGGLE, &state),
            Command::SetHostIsolation { isolate: false }
        );
    }

    #[test]
    fn clicking_a_row_maps_to_the_expected_ipc_action() {
        let mut state = TrayState::default();
        state.apply_status(status(vec![frozen(4242, 100)], false));

        let resume = command_for("resume:4242", &state);
        assert_eq!(resume, Command::Resume { pid: 4242 });
        match resume.to_user_action() {
            Some(UserAction::FalsePositiveResume {
                pid,
                add_to_whitelist,
                ..
            }) => {
                assert_eq!(pid, 4242);
                assert!(add_to_whitelist, "tray resume must also allowlist");
            }
            other => panic!("unexpected action {other:?}"),
        }

        let terminate = command_for("terminate:4242", &state);
        assert_eq!(terminate, Command::Terminate { pid: 4242 });
        assert!(matches!(
            terminate.to_user_action(),
            Some(UserAction::Terminate { pid: 4242, .. })
        ));

        assert!(matches!(
            command_for(ID_HOST_TOGGLE, &state).to_user_action(),
            Some(UserAction::HostIsolate { .. })
        ));
        assert_eq!(command_for(ID_QUIT, &state), Command::Quit);
        assert_eq!(command_for(ID_STATUS, &state), Command::Ignored);
        assert_eq!(command_for("resume:0", &state), Command::Ignored);
        assert_eq!(command_for("resume:not-a-pid", &state), Command::Ignored);
        assert_eq!(command_for("who-knows", &state), Command::Ignored);
    }

    #[test]
    fn the_stable_win32_rows_resolve_the_latest_freeze() {
        let mut state = TrayState::default();
        state.apply_status(status(vec![frozen(111, 100), frozen(4242, 120)], false));
        assert_eq!(
            command_for(ID_RESUME, &state),
            Command::Resume { pid: 4242 }
        );
        assert_eq!(
            command_for(ID_TERMINATE, &state),
            Command::Terminate { pid: 4242 }
        );

        state.apply_status(status(vec![], false));
        assert_eq!(command_for(ID_RESUME, &state), Command::Ignored);
        assert_eq!(command_for(ID_TERMINATE, &state), Command::Ignored);
    }

    #[test]
    fn a_disconnected_tray_says_so_and_disables_host_isolation() {
        let state = TrayState::disconnected("pipe not found");
        assert!(
            state.status_line().contains("서비스 연결 끊김"),
            "{}",
            state.status_line()
        );
        assert!(state.status_line().contains("pipe not found"));
        assert!(state.tooltip().starts_with("BlackWall — "));

        let menu = build_menu(&state);
        assert!(!menu.item(ID_HOST_TOGGLE).expect("host").enabled);
        assert!(menu.item(ID_QUIT).expect("quit").enabled);
    }

    #[test]
    fn a_service_that_does_not_report_protection_is_not_called_protected() {
        let mut snapshot = status(vec![], false);
        snapshot.protected = false;
        let mut state = TrayState::default();
        state.apply_status(snapshot);
        let line = state.status_line();
        assert!(line.contains("보호 확인 안 됨"), "{line}");
        assert!(!line.contains("보호 중"), "{line}");
        assert!(matches!(state.shield(), ShieldColor::Amber));
    }

    #[test]
    fn the_status_line_reports_the_last_action_result() {
        let mut state = TrayState::default();
        state.apply_status(status(vec![], false));
        state.last_result = Some("resume:4242:ok".to_string());
        let line = state.status_line();
        assert!(line.contains("보호 중"), "{line}");
        assert!(line.contains("resume:4242:ok"), "{line}");
    }

    #[test]
    fn the_rendered_menu_text_is_machine_readable() {
        let mut state = TrayState::default();
        state.apply_status(status(vec![frozen(4242, 100)], false));
        let text = build_menu(&state).render_text();

        assert!(text.contains("id=resume:4242 enabled=true"), "{text}");
        assert!(text.contains("id=terminate:4242 enabled=true"), "{text}");
        assert!(text.contains("id=host_toggle enabled=true"), "{text}");
        assert!(text.contains("id=quit enabled=true"), "{text}");
        for line in text.lines() {
            if line == "separator" {
                continue;
            }
            assert!(line.starts_with("id="), "unexpected line: {line}");
            assert!(line.contains(" enabled="), "unexpected line: {line}");
            assert!(line.contains(" label="), "unexpected line: {line}");
        }
    }

    #[test]
    fn the_tooltip_stays_short() {
        let mut state = TrayState::default();
        state.apply_status(status(vec![frozen(1, 100)], false));
        state.last_result = Some("x".repeat(400));
        assert!(state.tooltip().chars().count() <= 120);
    }

    #[test]
    fn the_icon_buffer_is_a_black_tile_with_a_vertical_data_wall() {
        for color in [ShieldColor::Green, ShieldColor::Amber, ShieldColor::Red] {
            let rgba = render_icon_rgba(color);
            assert_eq!(rgba.len(), (ICON_SIZE * ICON_SIZE * 4) as usize);
            let at = |x: u32, y: u32| -> [u8; 4] {
                let index = ((y * ICON_SIZE + x) * 4) as usize;
                [
                    rgba[index],
                    rgba[index + 1],
                    rgba[index + 2],
                    rgba[index + 3],
                ]
            };
            // The chamfered corners are transparent.
            assert_eq!(at(0, 0)[3], 0, "top-left corner must be transparent");
            assert_eq!(at(15, 15)[3], 0, "bottom-right corner must be transparent");
            // The tile is pitch black with a deep crimson frame.
            assert_eq!(at(2, 2), [5, 5, 10, 255]);
            assert_eq!(at(1, 8), [200, 13, 31, 255], "crimson frame");
            // The centre of the wall carries the status colour, opaque.
            let (red, green, blue) = color.rgb();
            assert_eq!(at(8, 8), [red, green, blue, 255]);
            // The centre spire is the tallest column and its tip is lit hotter.
            assert_eq!(at(8, 3)[3], 255, "spire reaches the top");
            assert_ne!(at(8, 3), at(8, 8), "spire tip is lit hot");
            assert!(at(8, 5)[0] >= at(8, 8)[0], "hot tip is brighter");
            // Gaps between the slats stay black; the outer slat starts low.
            assert_eq!(at(7, 8), [5, 5, 10, 255]);
            assert_eq!(at(4, 8), [5, 5, 10, 255], "outer slat is short");
            assert_eq!(at(4, 9), [red, green, blue, 255]);
            // Every slat stands on the base line.
            for x in [4, 6, 8, 10, 12] {
                assert_eq!(at(x, 12), [red, green, blue, 255], "slat x={x}");
            }
            assert_eq!(at(5, 13), [red, green, blue, 255], "base line");
        }

        // The three status colours are actually different.
        let green = render_icon_rgba(ShieldColor::Green);
        let red = render_icon_rgba(ShieldColor::Red);
        let amber = render_icon_rgba(ShieldColor::Amber);
        let centre = ((8 * ICON_SIZE + 8) * 4) as usize;
        assert_ne!(&green[centre..centre + 3], &red[centre..centre + 3]);
        assert_ne!(&green[centre..centre + 3], &amber[centre..centre + 3]);
        assert_ne!(&red[centre..centre + 3], &amber[centre..centre + 3]);
    }

    #[test]
    fn a_process_that_was_not_frozen_is_offered_as_an_isolation_to_lift() {
        // Issue #35: the suspend failed but the WFP block landed. The same `resume:<pid>` row
        // clears it; the words say what it is (not "동결") and what the click does.
        let mut blocked = frozen(22412, 100);
        blocked.image_path = r"D:\Maple\NxOverlay\DwarfAxe.exe".to_string();
        blocked.suspended = false;
        let mut state = TrayState::default();
        state.apply_status(status(vec![blocked], false));

        assert_eq!(state.suspended_count(), 0);
        assert_eq!(state.network_blocked_count(), 1);
        assert_eq!(
            state.status_line(),
            "위협 감지 — 1건 네트워크 차단(동결 실패)"
        );
        let menu = build_menu(&state);
        let recent = &menu.item(ID_RECENT_ALERT).expect("recent").label;
        assert!(
            recent.starts_with("최근 차단(동결 실패): DwarfAxe.exe"),
            "{recent}"
        );
        let resume = menu.item("resume:22412").expect("resume");
        assert!(resume.enabled);
        assert_eq!(resume.label, "[오탐: 격리 해제] DwarfAxe.exe (PID 22412)");
        assert_eq!(
            command_for("resume:22412", &state),
            Command::Resume { pid: 22412 }
        );

        // A mix of frozen and network-only records says both counts.
        let mut mixed = state.clone();
        let mut snap = mixed.status.clone().expect("snapshot");
        snap.frozen_processes.push(frozen(111, 100));
        mixed.apply_status(snap);
        assert_eq!(mixed.suspended_count(), 1);
        assert_eq!(
            mixed.status_line(),
            "위협 감지 — 1건 동결 · 1건 네트워크 차단"
        );
    }
}
