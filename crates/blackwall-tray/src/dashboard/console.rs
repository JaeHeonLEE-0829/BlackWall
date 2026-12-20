//! Log console — the service log in a green terminal, ready to copy into a bug report.
//!
//! The tray only **reads** `%ProgramData%\BlackWall\logs\blackwall-svc.log` (Users have read
//! access, see `paths.rs`). Only the tail is read, so a large log never stalls the window.

use std::path::{Path, PathBuf};

use super::Tone;

/// How many trailing lines the console shows.
pub const MAX_LINES: usize = 500;
/// How many trailing bytes are read to find them.
const TAIL_BYTES: u64 = 256 * 1024;

/// `%ProgramData%\BlackWall\logs\blackwall-svc.log`.
pub fn log_path() -> PathBuf {
    crate::paths::service_data_root()
        .join("logs")
        .join("blackwall-svc.log")
}

/// The last `max` complete lines of `text` (a partial first line from a mid-file read is dropped
/// when `partial_head` is set).
pub fn tail_lines(text: &str, max: usize, partial_head: bool) -> Vec<String> {
    let mut lines: Vec<&str> = text.lines().collect();
    if partial_head && !lines.is_empty() {
        lines.remove(0);
    }
    let skip = lines.len().saturating_sub(max);
    lines[skip..]
        .iter()
        .map(|line| line.trim_end().to_string())
        .collect()
}

/// Reads the tail of `path` as lines, or one line saying why it could not.
pub fn read_tail(path: &Path, max: usize) -> Result<Vec<String>, String> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = std::fs::File::open(path)
        .map_err(|err| format!("로그를 열 수 없습니다 ({}): {err}", path.display()))?;
    let len = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    let start = len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(start))
        .map_err(|err| format!("로그를 읽을 수 없습니다: {err}"))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|err| format!("로그를 읽을 수 없습니다: {err}"))?;
    Ok(tail_lines(&String::from_utf8_lossy(&bytes), max, start > 0))
}

/// Colour of one log line, from its `level=` field.
pub fn line_tone(line: &str) -> Tone {
    if line.contains("level=error") || line.contains("level=fatal") {
        Tone::Bad
    } else if line.contains("level=warn") {
        Tone::Warn
    } else {
        Tone::Good
    }
}

/// The open console: the lines it read and how many are revealed so far.
#[cfg(windows)]
pub struct ConsoleView {
    lines: Vec<String>,
    error: Option<String>,
    opened: std::time::Instant,
    copied_at: Option<std::time::Instant>,
}

#[cfg(windows)]
impl ConsoleView {
    /// Lines revealed per second by the "boot scroll" when the console opens.
    const REVEAL_PER_S: f32 = 900.0;

    /// Reads the log now and starts the reveal from the top.
    pub fn open() -> Self {
        let (lines, error) = match read_tail(&log_path(), MAX_LINES) {
            Ok(lines) => (lines, None),
            Err(err) => (Vec::new(), Some(err)),
        };
        Self {
            lines,
            error,
            opened: std::time::Instant::now(),
            copied_at: None,
        }
    }

    fn revealed(&self) -> usize {
        let shown = self.opened.elapsed().as_secs_f32() * Self::REVEAL_PER_S;
        (shown as usize).min(self.lines.len())
    }

    /// Draws the terminal; `true` while the reveal still animates.
    pub fn draw(&mut self, ui: &mut eframe::egui::Ui) -> bool {
        use eframe::egui::{self, Frame, Margin, RichText, Stroke};

        use super::{mix, rgb, theme};

        let green = rgb(theme::TERMINAL);
        let mut reload = false;
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "root@blackwall:~$ tail -n {MAX_LINES} blackwall-svc.log"
                ))
                .monospace()
                .size(12.5)
                .color(green),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let copy = egui::Button::new(RichText::new("⧉ 전체 복사").color(green))
                    .fill(mix(theme::BG, theme::TERMINAL, 0.10))
                    .stroke(Stroke::new(1.0_f32, green));
                if ui
                    .add(copy)
                    .on_hover_text("로그 전체를 클립보드로 복사합니다")
                    .clicked()
                {
                    ui.ctx().copy_text(self.lines.join("\r\n"));
                    self.copied_at = Some(std::time::Instant::now());
                }
                if ui.button("⟳ 새로고침").clicked() {
                    reload = true;
                }
                if self
                    .copied_at
                    .is_some_and(|at| at.elapsed().as_secs_f32() < 2.5)
                {
                    ui.label(
                        RichText::new(format!("✔ {}줄 복사됨", self.lines.len())).color(green),
                    );
                }
            });
        });
        if reload {
            let copied_at = self.copied_at;
            *self = Self::open();
            self.copied_at = copied_at;
        }

        let revealed = self.revealed();
        let animating = revealed < self.lines.len();
        Frame::none()
            .fill(egui::Color32::from_rgb(4, 8, 5))
            .stroke(Stroke::new(1.0_f32, green.gamma_multiply(0.45)))
            .rounding(8.0)
            .inner_margin(Margin::same(12.0))
            .show(ui, |ui| {
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        if let Some(error) = &self.error {
                            ui.label(RichText::new(error).monospace().color(rgb(theme::BAD)));
                        }
                        for (index, line) in self.lines[..revealed].iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("{:>4}", index + 1))
                                        .monospace()
                                        .size(12.0)
                                        .color(green.gamma_multiply(0.35)),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(line)
                                            .monospace()
                                            .size(12.0)
                                            .color(rgb(line_tone(line).rgb())),
                                    )
                                    .wrap_mode(egui::TextWrapMode::Extend),
                                );
                            });
                        }
                        // Blinking block cursor once the scroll has finished.
                        let blink = (self.opened.elapsed().as_millis() / 500).is_multiple_of(2);
                        ui.label(
                            RichText::new(if animating || blink { "█" } else { " " })
                                .monospace()
                                .size(12.0)
                                .color(green),
                        );
                    });
            });
        animating
    }
}

/// The plain-language card above the console when it was opened from the `!`.
/// Slides down and fades in from `opened`; returns `true` when the user acknowledged it.
#[cfg(windows)]
pub fn draw_story(
    ui: &mut eframe::egui::Ui,
    alert: &crate::alert::Alert,
    opened: std::time::Instant,
) -> bool {
    use eframe::egui::{self, Frame, Margin, RichText, Stroke};

    use super::{mix, rgb, theme};

    let t = (opened.elapsed().as_secs_f32() / 0.45).min(1.0);
    let eased = 1.0 - (1.0 - t).powi(3);
    let tone = if alert.level == "error" {
        theme::BAD
    } else {
        theme::ACCENT
    };
    let story = alert.story();
    let mut acknowledged = false;
    // Starts lower and rises into place.
    ui.add_space(2.0 + (1.0 - eased) * 18.0);
    Frame::none()
        .fill(mix(theme::PANEL, tone, 0.08 * eased))
        .stroke(Stroke::new(1.0_f32, rgb(tone).gamma_multiply(eased)))
        .rounding(10.0)
        .inner_margin(Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.multiply_opacity(eased);
            ui.horizontal(|ui| {
                super::logo::draw(ui, 52.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(format!("! {}", story.headline))
                            .size(17.0)
                            .strong()
                            .color(rgb(tone)),
                    );
                    ui.label(
                        RichText::new(format!("{} · {}", alert.title, alert.body))
                            .size(12.0)
                            .color(rgb(theme::MUTED)),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                    if ui
                        .button(RichText::new("✔ 확인 완료").color(rgb(theme::GOOD)))
                        .on_hover_text("이 알림을 읽었다고 표시하고 ! 를 지웁니다")
                        .clicked()
                    {
                        acknowledged = true;
                    }
                });
            });
            ui.add_space(6.0);
            for (index, (label, text)) in [
                ("무슨 일이 있었나요", story.what),
                ("블랙월이 한 일", story.done),
                ("지금 하실 일", story.next),
            ]
            .into_iter()
            .enumerate()
            {
                // Each row arrives a beat after the one above it.
                let row = ((opened.elapsed().as_secs_f32() - 0.25 - index as f32 * 0.18) / 0.3)
                    .clamp(0.0, 1.0);
                ui.horizontal_wrapped(|ui| {
                    ui.multiply_opacity(row);
                    ui.label(
                        RichText::new(format!("{} ›", label))
                            .size(12.5)
                            .strong()
                            .color(rgb(theme::ACCENT)),
                    );
                    ui.label(RichText::new(text).size(12.5).color(rgb(theme::TEXT)));
                });
            }
        });
    ui.add_space(8.0);
    acknowledged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tail_keeps_the_newest_lines_and_drops_a_cut_first_line() {
        let text = "ut line\none\ntwo\nthree\n";
        assert_eq!(tail_lines(text, 2, true), vec!["two", "three"]);
        assert_eq!(tail_lines(text, 10, true), vec!["one", "two", "three"]);
        assert_eq!(tail_lines("a\r\nb\r\n", 10, false), vec!["a", "b"]);
        assert!(tail_lines("", 10, true).is_empty());
    }

    #[test]
    fn lines_are_coloured_by_level() {
        assert_eq!(line_tone("[svc] level=info msg=\"x\""), Tone::Good);
        assert_eq!(line_tone("[svc] level=warn msg=\"x\""), Tone::Warn);
        assert_eq!(line_tone("[svc] level=error msg=\"x\""), Tone::Bad);
    }

    #[test]
    fn the_log_lives_under_the_service_data_root() {
        assert!(log_path().ends_with(Path::new("logs").join("blackwall-svc.log")));
    }
}
