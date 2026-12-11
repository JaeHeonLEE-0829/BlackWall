//! On-demand dashboard — the one screen that shows what BlackWall is doing.
//!
//! ## Why it is not a window that always exists
//!
//! The tray's idle budget is `< 7 MB` Working Set (TDD 0, KH-003). An `egui` context with a
//! GPU backend, a font atlas and a render target costs tens of megabytes, so the dashboard is
//! created when the user picks `[보호 상태 열기]` and **dropped the moment the window closes**
//! ([`open`] returns and every `eframe`/`glow` resource goes with it).
//!
//! ## Layering
//!
//! ```text
//! TrayState (IPC status snapshot)
//!      │  build_view()            ← platform independent, unit tested on Linux
//!      ▼
//! DashboardView  ── render_text() ──▶ `blackwall-tray --print-dashboard` (CI assertion)
//!      │  draw()                 ← #[cfg(windows)] egui, no logic of its own
//!      ▼
//! buttons ──▶ DashboardAction ──▶ UserAction ──▶ \\.\pipe\BlackWallIPC
//! ```
//!
//! The view model is plain data so the layout, the labels, the enabled rules and the action
//! mapping are all verified without a window (the same reason `model::build_menu` exists,
//! KH-017). Nothing in this file terminates a process by itself: the buttons send the same
//! authorized IPC actions the menu does.

// The view model, the text renderer and the action mapping are used by `--print-dashboard`
// on every platform, but several helpers (the font lookup, `open`, the button-to-action
// lookup) are only reachable from the Windows `egui` layer.
#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};

use blackwall_core::ipc::{StatusSnapshot, UserAction};

use crate::model::{image_name, TrayState};

/// Window title (also used by `--print-dashboard`).
pub const TITLE: &str = "BlackWall — 보호 상태";
/// Window size on first open.
#[cfg(windows)]
pub const DEFAULT_SIZE: [f32; 2] = [760.0, 540.0];
/// How often the open dashboard refreshes its snapshot.
#[cfg(windows)]
pub const REFRESH_MS: u64 = 1_000;

/// Colour intent of one status value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Everything is fine.
    Good,
    /// Worth noticing (host isolated, service unreachable).
    Warn,
    /// A threat was detected.
    Bad,
    /// Plain information.
    Neutral,
}

impl Tone {
    /// Stable name used by `--print-dashboard` and tests.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Warn => "warn",
            Self::Bad => "bad",
            Self::Neutral => "neutral",
        }
    }
}

/// One "label: value" row of the protection panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusRow {
    /// Row label.
    pub label: String,
    /// Row value.
    pub value: String,
    /// How to colour the value.
    pub tone: Tone,
}

/// One incident in the "recent incidents" list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentRow {
    /// Process ID.
    pub pid: u32,
    /// Executable file name.
    pub image: String,
    /// Score at freeze time.
    pub score: u32,
    /// Quarantine directory, when one was written.
    pub quarantine: Option<String>,
    /// Freeze time in Unix epoch milliseconds.
    pub frozen_at_ms: u64,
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
}

/// What a dashboard button means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DashboardAction {
    /// "False positive: resume" — resume, unblock and allowlist.
    Resume {
        /// Target process.
        pid: u32,
    },
    /// Terminate the frozen process (explicit user decision).
    Terminate {
        /// Target process.
        pid: u32,
    },
    /// Host-wide isolation toggle.
    SetHostIsolation {
        /// `true` to isolate.
        isolate: bool,
    },
    /// Close the window (the tray keeps protecting).
    Close,
}

impl DashboardAction {
    /// Maps the button to the IPC action it sends.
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
            Self::SetHostIsolation { isolate } => Some(if *isolate {
                UserAction::HostIsolate {
                    reason: Some("dashboard: one-click host isolation".to_string()),
                }
            } else {
                UserAction::HostUnisolate
            }),
            Self::Close => None,
        }
    }
}

/// Everything the dashboard draws, as plain data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardView {
    /// Title bar text.
    pub title: String,
    /// One-line summary (the tray's status line).
    pub summary: String,
    /// Protection panel.
    pub status_rows: Vec<StatusRow>,
    /// Recent incidents, newest first.
    pub incidents: Vec<IncidentRow>,
    /// Buttons, in draw order.
    pub buttons: Vec<ActionButton>,
    /// Result of the last action the user pressed.
    pub last_result: Option<String>,
    /// Last transport error, when the service could not be reached.
    pub error: Option<String>,
}

impl DashboardView {
    /// Plain-text rendering used by `--print-dashboard` (and by the smoke script).
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("title={}\n", self.title));
        out.push_str(&format!("summary={}\n", self.summary));
        for row in &self.status_rows {
            out.push_str(&format!(
                "status id={} tone={} value={}\n",
                slug(&row.label),
                row.tone.name(),
                row.value
            ));
        }
        if self.incidents.is_empty() {
            out.push_str("incident none\n");
        } else {
            for incident in &self.incidents {
                out.push_str(&format!(
                    "incident pid={} score={} image={} frozen_at_ms={}\n",
                    incident.pid, incident.score, incident.image, incident.frozen_at_ms
                ));
            }
        }
        for button in &self.buttons {
            out.push_str(&format!(
                "button id={} enabled={} label={}\n",
                button.id, button.enabled, button.label
            ));
        }
        if let Some(result) = &self.last_result {
            out.push_str(&format!("last_result={result}\n"));
        }
        if let Some(error) = &self.error {
            out.push_str(&format!("error={error}\n"));
        }
        out
    }
}

/// Stable slug of a Korean label, used by the headless dump.
fn slug(label: &str) -> String {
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

/// Builds the dashboard model from the last status snapshot.
pub fn build_view(state: &TrayState) -> DashboardView {
    let status = state.status.as_ref();
    let frozen = status
        .map(|snapshot| snapshot.frozen_processes.len())
        .unwrap_or(0);

    let protection = if !state.connected {
        StatusRow {
            label: "보호 상태".to_string(),
            value: "서비스 연결 안 됨".to_string(),
            tone: Tone::Warn,
        }
    } else if frozen > 0 {
        StatusRow {
            label: "보호 상태".to_string(),
            value: format!("보호 중 — 위협 {frozen}건 동결"),
            tone: Tone::Bad,
        }
    } else {
        StatusRow {
            label: "보호 상태".to_string(),
            value: "보호 중".to_string(),
            tone: Tone::Good,
        }
    };

    let mut status_rows = vec![
        protection,
        StatusRow {
            label: "동결된 프로세스".to_string(),
            value: format!("{frozen}건"),
            tone: if frozen > 0 { Tone::Bad } else { Tone::Good },
        },
        StatusRow {
            label: "호스트 격리".to_string(),
            value: if state.host_isolated() {
                "켜짐 (루프백·DHCP만 허용)".to_string()
            } else {
                "꺼짐".to_string()
            },
            tone: if state.host_isolated() {
                Tone::Warn
            } else {
                Tone::Neutral
            },
        },
    ];

    if let Some(snapshot) = status {
        status_rows.push(StatusRow {
            label: "감시 폴더".to_string(),
            value: if snapshot.watched_directories.is_empty() {
                "없음".to_string()
            } else {
                snapshot.watched_directories.join(", ")
            },
            tone: if snapshot.watched_directories.is_empty() {
                Tone::Warn
            } else {
                Tone::Neutral
            },
        });
        status_rows.push(StatusRow {
            label: "가동 시간".to_string(),
            value: format_duration(snapshot.uptime_secs),
            tone: Tone::Neutral,
        });
        status_rows.push(StatusRow {
            label: "서비스 버전".to_string(),
            value: snapshot.service_version.clone(),
            tone: Tone::Neutral,
        });
    }

    let incidents: Vec<IncidentRow> = status
        .map(|snapshot| {
            let mut rows: Vec<IncidentRow> = snapshot
                .frozen_processes
                .iter()
                .map(|process| IncidentRow {
                    pid: process.pid,
                    image: image_name(&process.image_path),
                    score: process.score,
                    quarantine: process.dump_path.clone(),
                    frozen_at_ms: process.frozen_at_ms,
                })
                .collect();
            rows.sort_by_key(|row| std::cmp::Reverse(row.frozen_at_ms));
            rows
        })
        .unwrap_or_default();

    // The buttons act on the newest freeze, exactly like the menu rows.
    let target = incidents.first();
    let buttons = vec![
        ActionButton {
            id: format!(
                "dashboard:resume:{}",
                target.map(|row| row.pid).unwrap_or(0)
            ),
            label: match target {
                Some(row) => format!("[오탐: 재개] {} (PID {})", row.image, row.pid),
                None => "[오탐: 재개]".to_string(),
            },
            enabled: target.is_some() && state.connected,
            action: DashboardAction::Resume {
                pid: target.map(|row| row.pid).unwrap_or(0),
            },
        },
        ActionButton {
            id: format!(
                "dashboard:terminate:{}",
                target.map(|row| row.pid).unwrap_or(0)
            ),
            label: match target {
                Some(row) => format!("[프로세스 종료] {} (PID {})", row.image, row.pid),
                None => "[프로세스 종료]".to_string(),
            },
            enabled: target.is_some() && state.connected,
            action: DashboardAction::Terminate {
                pid: target.map(|row| row.pid).unwrap_or(0),
            },
        },
        ActionButton {
            id: "dashboard:host_toggle".to_string(),
            label: if state.host_isolated() {
                "[호스트 격리 해제]".to_string()
            } else {
                "[호스트 격리]".to_string()
            },
            enabled: state.connected,
            action: DashboardAction::SetHostIsolation {
                isolate: !state.host_isolated(),
            },
        },
        ActionButton {
            id: "dashboard:close".to_string(),
            label: "[닫기]".to_string(),
            enabled: true,
            action: DashboardAction::Close,
        },
    ];

    DashboardView {
        title: TITLE.to_string(),
        summary: state.status_line(),
        status_rows,
        incidents,
        buttons,
        last_result: state.last_result.clone(),
        error: state.last_error.clone(),
    }
}

/// Maps a button id back to its action (used by the smoke test and the egui layer).
pub fn action_for(button_id: &str, view: &DashboardView) -> Option<DashboardAction> {
    view.buttons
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
/// Kept as a free function so the egui layer only worries about drawing.
pub fn refresh(state: &mut TrayState, fetch: impl FnOnce() -> Result<StatusSnapshot, String>) {
    match fetch() {
        Ok(status) => state.apply_status(status),
        Err(err) => state.apply_error(err),
    }
}

/// Location of a Korean-capable font, if one is installed.
///
/// `egui`'s bundled fonts are Latin-only, so the Korean labels ("오탐: 재개") would render as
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

/// Opens the dashboard window; returns when the user closes it.
///
/// Every `egui`/`glow` resource is released before this function returns (KH-003).
#[cfg(windows)]
pub fn open(initial: TrayState) -> Result<(), String> {
    let app = DashboardApp::new(initial);
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(TITLE)
            .with_inner_size(DEFAULT_SIZE)
            .with_min_inner_size([560.0, 400.0]),
        ..Default::default()
    };
    eframe::run_native(
        "blackwall-dashboard",
        options,
        Box::new(move |cc| {
            configure_fonts(&cc.egui_ctx);
            Ok(Box::new(app))
        }),
    )
    .map_err(|err| err.to_string())
}

/// Non-Windows builds have no windowing backend; the text dump is the portable equivalent.
#[cfg(not(windows))]
pub fn open(_initial: TrayState) -> Result<(), String> {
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

#[cfg(windows)]
struct DashboardApp {
    state: TrayState,
    view: DashboardView,
    last_refresh: std::time::Instant,
    last_action: Option<String>,
}

#[cfg(windows)]
impl DashboardApp {
    fn new(state: TrayState) -> Self {
        Self {
            view: build_view(&state),
            state,
            last_refresh: std::time::Instant::now(),
            last_action: None,
        }
    }

    fn refresh(&mut self) {
        refresh(&mut self.state, crate::fetch_status);
        self.state.last_result = self.last_action.clone();
        self.view = build_view(&self.state);
        self.last_refresh = std::time::Instant::now();
    }

    fn press(&mut self, button_id: &str) {
        let Some(action) =
            action_for(button_id, &self.view).and_then(|action| action.to_user_action())
        else {
            return;
        };
        let outcome = match crate::send(&action) {
            Ok(crate::pipe_client::ActionReply::Confirmed(result)) => {
                if result.accepted {
                    format!("{}: {}", result.action, result.detail)
                } else {
                    format!("{} 거부됨: {}", result.action, result.detail)
                }
            }
            Ok(crate::pipe_client::ActionReply::Unconfirmed(_)) => {
                format!("{}: 서비스 응답 확인 불가", action.name())
            }
            Err(err) => format!("{}: {err}", action.name()),
        };
        self.last_action = Some(outcome);
        self.refresh();
    }
}

#[cfg(windows)]
impl eframe::App for DashboardApp {
    fn update(&mut self, ctx: &eframe::egui::Context, _frame: &mut eframe::Frame) {
        use eframe::egui::{self, Color32, RichText};

        if self.last_refresh.elapsed().as_millis() as u64 >= REFRESH_MS {
            self.refresh();
        }

        egui::TopBottomPanel::top("blackwall_header").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.heading(TITLE);
            ui.label(&self.view.summary);
            ui.add_space(6.0);
        });

        egui::TopBottomPanel::bottom("blackwall_actions").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                for button in self.view.buttons.clone() {
                    let response = ui.add_enabled(
                        button.enabled,
                        egui::Button::new(button.label.clone()).min_size(egui::vec2(0.0, 30.0)),
                    );
                    if response.clicked() {
                        if matches!(button.action, DashboardAction::Close) {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        } else {
                            self.press(&button.id);
                        }
                    }
                }
            });
            if let Some(result) = &self.view.last_result {
                ui.label(RichText::new(result).small());
            }
            if let Some(error) = &self.view.error {
                ui.label(
                    RichText::new(error)
                        .small()
                        .color(Color32::from_rgb(200, 120, 0)),
                );
            }
            ui.add_space(6.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::Grid::new("blackwall_status")
                .num_columns(2)
                .spacing([18.0, 6.0])
                .striped(true)
                .show(ui, |ui| {
                    for row in &self.view.status_rows {
                        ui.label(row.label.clone());
                        let color = match row.tone {
                            Tone::Good => Color32::from_rgb(40, 150, 70),
                            Tone::Warn => Color32::from_rgb(190, 120, 0),
                            Tone::Bad => Color32::from_rgb(190, 40, 40),
                            Tone::Neutral => ui.visuals().text_color(),
                        };
                        ui.label(RichText::new(row.value.clone()).color(color));
                        ui.end_row();
                    }
                });

            ui.separator();
            ui.label(RichText::new("최근 사건").strong());
            if self.view.incidents.is_empty() {
                ui.label("동결된 프로세스가 없습니다.");
            } else {
                egui::ScrollArea::vertical()
                    .max_height(220.0)
                    .show(ui, |ui| {
                        for incident in &self.view.incidents {
                            ui.horizontal(|ui| {
                                ui.label(format!("PID {}", incident.pid));
                                ui.label(RichText::new(&incident.image).monospace());
                                ui.label(format!("점수 {}", incident.score));
                            });
                            if let Some(dir) = &incident.quarantine {
                                ui.label(RichText::new(dir).small());
                            }
                        }
                    });
            }
        });

        // The dashboard is an on-demand view: poll only while it is open.
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Nothing to keep: the view model is plain data and the context is dropped by
        // eframe right after this call (KH-003).
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_core::ipc::FrozenProcess;

    fn status(frozen: Vec<FrozenProcess>, host_isolated: bool) -> StatusSnapshot {
        let active_alerts = frozen.len() as u32;
        StatusSnapshot {
            protocol_version: blackwall_core::ipc::PROTOCOL_VERSION,
            service_version: "0.1.0".to_string(),
            protected: true,
            host_isolated,
            uptime_secs: 3_725,
            frozen_processes: frozen,
            active_alerts,
            watched_directories: vec![r"C:\Users\me\Documents".to_string()],
            captured_at_ms: 1_000,
        }
    }

    fn frozen(pid: u32, score: u32, frozen_at_ms: u64) -> FrozenProcess {
        FrozenProcess {
            pid,
            group_id: u64::from(pid),
            image_path: format!(r"C:\Users\me\Downloads\sim_{pid}.exe"),
            score,
            frozen_at_ms,
            dump_path: Some(format!(
                r"C:\ProgramData\BlackWall\Quarantine\{pid}\fast_rw_dump.bin"
            )),
        }
    }

    fn connected(snapshot: StatusSnapshot) -> TrayState {
        let mut state = TrayState::disconnected("not queried");
        state.apply_status(snapshot);
        state
    }

    #[test]
    fn a_healthy_service_shows_protection_and_no_incidents() {
        let view = build_view(&connected(status(Vec::new(), false)));
        assert!(view.incidents.is_empty());
        assert_eq!(view.status_rows[0].value, "보호 중");
        assert_eq!(view.status_rows[0].tone, Tone::Good);
        assert_eq!(view.status_rows[1].value, "0건");
        assert_eq!(view.status_rows[2].value, "꺼짐");

        let text = view.render_text();
        assert!(
            text.contains("status id=protection tone=good value=보호 중"),
            "{text}"
        );
        assert!(text.contains("incident none"), "{text}");
        assert!(
            text.contains("button id=dashboard:resume:0 enabled=false"),
            "{text}"
        );
        assert!(
            text.contains("button id=dashboard:host_toggle enabled=true"),
            "{text}"
        );
    }

    #[test]
    fn a_frozen_process_fills_the_incident_list_and_the_action_buttons() {
        let view = build_view(&connected(status(vec![frozen(4242, 100, 1_500)], false)));
        assert!(!view.incidents.is_empty());
        assert_eq!(view.incidents.len(), 1);
        assert_eq!(view.incidents[0].pid, 4242);
        assert_eq!(view.incidents[0].image, "sim_4242.exe");
        assert_eq!(view.status_rows[0].tone, Tone::Bad);
        assert!(view.status_rows[0].value.contains("1건"));

        let text = view.render_text();
        assert!(
            text.contains("incident pid=4242 score=100 image=sim_4242.exe frozen_at_ms=1500"),
            "{text}"
        );
        assert!(
            text.contains("button id=dashboard:resume:4242 enabled=true"),
            "{text}"
        );
        assert!(
            text.contains("button id=dashboard:terminate:4242 enabled=true"),
            "{text}"
        );

        let resume = action_for("dashboard:resume:4242", &view).expect("resume action");
        assert_eq!(resume, DashboardAction::Resume { pid: 4242 });
        let Some(UserAction::FalsePositiveResume {
            pid,
            add_to_whitelist,
            ..
        }) = resume.to_user_action()
        else {
            panic!("resume must map to FalsePositiveResume");
        };
        assert_eq!(pid, 4242);
        assert!(add_to_whitelist);

        let terminate = action_for("dashboard:terminate:4242", &view).expect("terminate");
        assert!(matches!(
            terminate.to_user_action(),
            Some(UserAction::Terminate { pid: 4242, .. })
        ));
    }

    #[test]
    fn incidents_are_listed_newest_first() {
        let view = build_view(&connected(status(
            vec![frozen(1, 100, 100), frozen(2, 120, 900), frozen(3, 90, 500)],
            false,
        )));
        assert_eq!(
            view.incidents.iter().map(|row| row.pid).collect::<Vec<_>>(),
            vec![2, 3, 1]
        );
        assert_eq!(view.incidents[0].score, 120);
    }

    #[test]
    fn host_isolation_is_reflected_in_the_row_and_the_toggle() {
        let view = build_view(&connected(status(Vec::new(), true)));
        assert_eq!(view.status_rows[2].value, "켜짐 (루프백·DHCP만 허용)");
        assert_eq!(view.status_rows[2].tone, Tone::Warn);
        let toggle = action_for("dashboard:host_toggle", &view).expect("toggle");
        assert_eq!(toggle, DashboardAction::SetHostIsolation { isolate: false });
        assert!(matches!(
            toggle.to_user_action(),
            Some(UserAction::HostUnisolate)
        ));
    }

    #[test]
    fn a_disconnected_service_disables_every_action_but_close() {
        let mut state = TrayState::disconnected("pipe unavailable");
        state.apply_error("pipe unavailable");
        let view = build_view(&state);
        assert!(!view.buttons[0].enabled);
        assert!(!view.buttons[1].enabled);
        assert!(!view.buttons[2].enabled);
        assert!(view.buttons[3].enabled, "close is always possible");
        assert_eq!(view.status_rows[0].tone, Tone::Warn);
        assert!(view.render_text().contains("error=pipe unavailable"));
    }

    #[test]
    fn action_for_ignores_disabled_buttons_and_unknown_ids() {
        let view = build_view(&TrayState::disconnected("closed"));
        assert_eq!(action_for("dashboard:resume:0", &view), None);
        assert_eq!(action_for("dashboard:not_a_button", &view), None);
        assert_eq!(
            action_for("dashboard:close", &view),
            Some(DashboardAction::Close)
        );
        assert_eq!(DashboardAction::Close.to_user_action(), None);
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
        refresh(&mut state, || Ok(status(Vec::new(), false)));
        assert!(state.connected);
        assert!(state.last_error.is_none());

        refresh(&mut state, || Err("pipe unavailable".to_string()));
        assert!(!state.connected);
        assert_eq!(state.last_error.as_deref(), Some("pipe unavailable"));
    }

    #[cfg(not(windows))]
    #[test]
    fn opening_the_dashboard_outside_windows_explains_the_limit() {
        // On Windows this test would create a real window; there the CI smoke script is
        // what exercises the dashboard instead (it has a desktop-less session).
        let err = open(TrayState::disconnected("test")).expect_err("Windows-only");
        assert!(err.contains("--print-dashboard"), "{err}");
    }
}
