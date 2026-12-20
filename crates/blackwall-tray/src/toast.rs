//! The BlackWall toast: a small card that slides in above the taskbar's right end.
//!
//! It is a short-lived child (`blackwall-tray --toast`) for the same reason the dashboard is
//! (#27: the GL context's memory only returns when its process exits). It reads the pending
//! alert written by [`crate::notify::ToastSink`]; a click opens the dashboard, whose `!` tells
//! the whole story. Dismissing it leaves the alert pending behind that `!`.

use crate::alert::Alert;

/// Card size in points.
const SIZE: [f32; 2] = [400.0, 128.0];
/// Gap to the work area's corner.
const MARGIN: f32 = 14.0;
/// Slide-in / slide-out durations.
const SLIDE_IN_S: f32 = 0.38;
const SLIDE_OUT_S: f32 = 0.24;
/// How long it stays when nobody touches it.
const LINGER_S: f32 = 12.0;

/// Starts `blackwall-tray --toast` without waiting for it.
pub fn spawn_child() -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe =
        std::env::current_exe().map_err(|err| format!("cannot find this executable: {err}"))?;
    std::process::Command::new(exe)
        .arg("--toast")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("cannot start the toast process: {err}"))
}

/// Shows the pending alert as a toast; returns when it is gone. No alert: nothing to show.
pub fn run() -> Result<(), String> {
    let Some(alert) = crate::alert::load_from(&crate::alert::path()) else {
        return Ok(());
    };
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("BlackWall 알림")
            .with_inner_size(SIZE)
            .with_decorations(false)
            .with_transparent(true)
            .with_resizable(false)
            .with_taskbar(false)
            .with_window_level(eframe::egui::WindowLevel::AlwaysOnTop)
            // Hidden until the first frame has moved it into the corner.
            .with_visible(false),
        ..Default::default()
    };
    eframe::run_native(
        "blackwall-toast",
        options,
        Box::new(move |cc| {
            crate::dashboard::configure_fonts(&cc.egui_ctx);
            crate::dashboard::apply_theme(&cc.egui_ctx);
            Ok(Box::new(Toast::new(alert)))
        }),
    )
    .map_err(|err| err.to_string())
}

struct Toast {
    alert: Alert,
    opened: std::time::Instant,
    placed: bool,
    /// Lingering time already spent (paused while hovered).
    lingered: f32,
    last_frame: std::time::Instant,
    closing: Option<(std::time::Instant, bool)>,
}

impl Toast {
    fn new(alert: Alert) -> Self {
        let now = std::time::Instant::now();
        Self {
            alert,
            opened: now,
            placed: false,
            lingered: 0.0,
            last_frame: now,
            closing: None,
        }
    }

    fn place(&mut self, ctx: &eframe::egui::Context) {
        use eframe::egui::{pos2, ViewportCommand};
        let ppp = ctx.pixels_per_point().max(0.5);
        let (right, bottom) = work_area_bottom_right()
            .map(|(r, b)| (r as f32 / ppp, b as f32 / ppp))
            .or_else(|| {
                ctx.input(|i| i.viewport().monitor_size)
                    .map(|m| (m.x, m.y - 48.0))
            })
            .unwrap_or((1280.0, 720.0));
        ctx.send_viewport_cmd(ViewportCommand::OuterPosition(pos2(
            right - SIZE[0] - MARGIN,
            bottom - SIZE[1] - MARGIN,
        )));
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        self.opened = std::time::Instant::now();
        self.placed = true;
    }

    fn close(&mut self, open_dashboard: bool) {
        if self.closing.is_none() {
            self.closing = Some((std::time::Instant::now(), open_dashboard));
        }
    }
}

impl eframe::App for Toast {
    fn clear_color(&self, _visuals: &eframe::egui::Visuals) -> [f32; 4] {
        [0.0; 4]
    }

    fn update(&mut self, ctx: &eframe::egui::Context, _frame: &mut eframe::Frame) {
        use eframe::egui::{self, pos2, vec2, Align2, FontId, Rect, Sense, Stroke};

        use crate::dashboard::{logo, mix, rgb, theme};

        if !self.placed {
            self.place(ctx);
        }
        let now = std::time::Instant::now();
        let dt = now.duration_since(self.last_frame).as_secs_f32();
        self.last_frame = now;

        // 0 → 1 slide-in (ease-out cubic), then 1 → 0 on the way out.
        let t_in = (self.opened.elapsed().as_secs_f32() / SLIDE_IN_S).min(1.0);
        let mut shown = 1.0 - (1.0 - t_in).powi(3);
        if let Some((at, open_dashboard)) = self.closing {
            let t_out = (at.elapsed().as_secs_f32() / SLIDE_OUT_S).min(1.0);
            shown *= 1.0 - t_out * t_out;
            if t_out >= 1.0 {
                if open_dashboard {
                    let tab = self
                        .alert
                        .kind()
                        .map(|kind| crate::dashboard::Tab::from_target(kind.target_tab()))
                        .unwrap_or(crate::dashboard::Tab::Overview);
                    if let Err(err) = crate::dashboard::spawn_child(tab) {
                        eprintln!("[toast] dashboard: {err}");
                    }
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
        }

        let tone = match self.alert.level.as_str() {
            "error" => theme::BAD,
            "warning" => theme::ACCENT,
            _ => theme::GOOD,
        };
        let pulse = (self.opened.elapsed().as_secs_f32() * 3.2).sin() * 0.5 + 0.5;

        egui::CentralPanel::default()
            .frame(egui::Frame::none())
            .show(ctx, |ui| {
                let full = ui.max_rect();
                let card = full
                    .translate(vec2((1.0 - shown) * (SIZE[0] + 20.0), 0.0))
                    .shrink(2.0);
                let response = ui.interact(card, ui.id().with("toast"), Sense::click());
                let hovered = response.hovered();
                if !hovered && self.closing.is_none() && t_in >= 1.0 {
                    self.lingered += dt;
                }
                let painter = ui.painter();
                let alpha = shown.clamp(0.0, 1.0);

                painter.rect(
                    card,
                    12.0,
                    rgb(theme::PANEL).gamma_multiply(alpha),
                    Stroke::new(
                        1.0_f32,
                        mix(
                            theme::LINE,
                            tone,
                            if hovered { 0.9 } else { 0.45 + 0.3 * pulse },
                        )
                        .gamma_multiply(alpha),
                    ),
                );
                // Accent bar on the left edge.
                painter.rect_filled(
                    Rect::from_min_size(card.min, vec2(4.0, card.height())),
                    egui::Rounding {
                        nw: 12.0,
                        sw: 12.0,
                        ne: 0.0,
                        se: 0.0,
                    },
                    rgb(tone).gamma_multiply(alpha),
                );

                // Crimson data streams rising on the right of the card (cyberpunk backdrop).
                for i in 0..14 {
                    let seed = (i as f32 * 12.9898).sin() * 43_758.547;
                    let frac = seed - seed.floor();
                    let x = card.left() + card.width() * (0.42 + 0.56 * frac);
                    let breathe =
                        ((self.opened.elapsed().as_secs_f32() * 0.9 + i as f32 * 0.6).sin() * 0.5
                            + 0.5)
                            .powi(2);
                    let a = alpha * (0.05 + 0.16 * breathe) * ((x - card.left()) / card.width());
                    painter.line_segment(
                        [
                            pos2(x, card.top() + card.height() * (0.25 + 0.5 * frac)),
                            pos2(x, card.bottom() - 2.0),
                        ],
                        Stroke::new(1.0_f32, rgb(theme::ACCENT).gamma_multiply(a)),
                    );
                }

                // Logo with a pulsing ring.
                let logo_rect = Rect::from_min_size(card.min + vec2(16.0, 22.0), vec2(64.0, 64.0));
                painter.circle_stroke(
                    logo_rect.center(),
                    34.0 + 4.0 * pulse,
                    Stroke::new(
                        2.0_f32,
                        rgb(tone).gamma_multiply(alpha * (1.0 - pulse) * 0.8),
                    ),
                );
                logo::paint(painter, logo_rect);

                let text_x = logo_rect.right() + 16.0;
                // Clipped so it never runs under the close button.
                let tag = clip(
                    &format!("⚠ 확인 필요 · {}", self.alert.story().headline),
                    22,
                );
                painter.text(
                    pos2(text_x, card.top() + 18.0),
                    Align2::LEFT_TOP,
                    tag,
                    FontId::proportional(12.0),
                    rgb(tone).gamma_multiply(alpha),
                );
                painter.text(
                    pos2(text_x, card.top() + 40.0),
                    Align2::LEFT_TOP,
                    clip(&self.alert.title, 26),
                    FontId::proportional(16.0),
                    rgb(theme::TEXT).gamma_multiply(alpha),
                );
                painter.text(
                    pos2(text_x, card.top() + 66.0),
                    Align2::LEFT_TOP,
                    clip(&self.alert.body, 38),
                    FontId::proportional(12.0),
                    rgb(theme::MUTED).gamma_multiply(alpha),
                );
                painter.text(
                    pos2(card.right() - 14.0, card.bottom() - 20.0),
                    Align2::RIGHT_CENTER,
                    "클릭하여 확인 ›",
                    FontId::proportional(12.0),
                    rgb(if hovered { theme::ACCENT } else { theme::MUTED }).gamma_multiply(alpha),
                );

                // Time left.
                let left = 1.0 - (self.lingered / LINGER_S).min(1.0);
                let bar = Rect::from_min_size(
                    pos2(card.left() + 4.0, card.bottom() - 3.0),
                    vec2((card.width() - 4.0) * left, 3.0),
                );
                painter.rect_filled(bar, 1.5, rgb(tone).gamma_multiply(alpha * 0.8));

                // Close cross in the corner, drawn with lines (the fonts have no ✕ glyph).
                let close_rect = Rect::from_center_size(
                    pos2(card.right() - 16.0, card.top() + 16.0),
                    vec2(20.0, 20.0),
                );
                let close = ui.interact(close_rect, ui.id().with("toast_close"), Sense::click());
                let cross = Stroke::new(
                    1.6_f32,
                    rgb(if close.hovered() {
                        theme::TEXT
                    } else {
                        theme::MUTED
                    })
                    .gamma_multiply(alpha),
                );
                let c = close_rect.center();
                painter.line_segment([c + vec2(-4.5, -4.5), c + vec2(4.5, 4.5)], cross);
                painter.line_segment([c + vec2(-4.5, 4.5), c + vec2(4.5, -4.5)], cross);

                if close.clicked() {
                    self.close(false);
                } else if response.clicked() {
                    self.close(true);
                }
                if hovered {
                    ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
                }
            });

        if self.lingered >= LINGER_S {
            self.close(false);
        }
        ctx.request_repaint();
    }
}

/// `text` cut to `max` characters with an ellipsis.
fn clip(text: &str, max: usize) -> String {
    let line = text.lines().next().unwrap_or_default();
    if line.chars().count() <= max {
        line.to_string()
    } else {
        format!("{}…", line.chars().take(max - 1).collect::<String>())
    }
}

/// The work area's bottom-right corner in physical pixels (the taskbar excluded).
fn work_area_bottom_right() -> Option<(i32, i32)> {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
    };
    let mut area = RECT::default();
    // SAFETY: SPI_GETWORKAREA writes one RECT into the buffer we pass.
    unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some(std::ptr::addr_of_mut!(area).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    }
    .ok()?;
    Some((area.right, area.bottom))
}
