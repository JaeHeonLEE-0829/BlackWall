//! Tab 3 — `--doctor`: every check the service reports, and the one button that repairs what
//! is broken.
//!
//! The service owns the checks (`blackwall_svc::doctor`); this tab is a faithful view of one
//! `--doctor --json` document plus three buttons:
//!
//! | button | command | writes |
//! | :--- | :--- | :--- |
//! | `[전체 다시 점검]` | `--doctor --json --no-repair` | nothing |
//! | `[손상 파일 자동 복구]` | `--doctor --json` | renames a *corrupt* file to `.corrupt-<stamp>` and recreates it |
//! | `[진단 JSON 내보내기]` | — | one JSON file under `%LOCALAPPDATA%\BlackWall\exports` |
//! | `[지원 번들 내보내기]` | `blackwall-svc --support-bundle <DIR> --json` | one folder under `%LOCALAPPDATA%\BlackWall\support` |
//!
//! A tab that never ran keeps the known slot names visible (`checks=0 loaded=false`) so the
//! first paint is the mockup, not an empty box, and `--print-doctor` can be asserted before
//! any child process exists.
//!
//! ## The list is the service's list, plus a tail
//!
//! [`CHECK_IDS`] is the order this build draws, not the set it is willing to draw: a check
//! the service adds in a later release is appended after the known ones instead of being
//! dropped. Hard-coding the *set* is how wave 3 shipped a tab that silently lost three of ten
//! checks when the service grew (KH-074); hard-coding only the *order* cannot lose anything.

#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{ActionButton, Badge, DashboardAction, Tone};

/// Tab title.
pub const TITLE: &str = "자가진단 (--doctor)";
/// The checks the service reports, in the order the dashboard lists them.
///
/// Every id the service emits has to be listed here, or the window would silently drop it:
/// `ordered_checks()` shows these slots and nothing else, so a check missing from this list
/// is invisible in the screenshot while `--print-doctor` still counts it (KH-074).
pub const CHECK_IDS: [&str; 15] = [
    "kernel-port",
    "etw",
    "intel-db",
    "config-json",
    "font",
    "data-dir",
    "driver-staging",
    "isolation-state",
    "retention",
    "startup-lock",
    "intel-rules",
    "service-recovery",
    "firewall-engine",
    // Hardening wave 11: the crash-history check. Appended, never inserted: the screenshot
    // and the doctor tab keep the order the user has already seen (KH-082).
    "crash-loop",
    // Hardening wave 18: who holds the IPC pipe names. Appended for the same reason.
    "ipc-pipe",
];

/// One check result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheckRow {
    /// Stable id (`kernel-port`, ...).
    pub id: String,
    /// Korean title from the service.
    pub title: String,
    /// What was measured.
    pub detail: String,
    /// `PASS` / `WARN` / `FAIL`.
    pub status: String,
    /// Outcome pill.
    pub badge: Badge,
    /// What to do about it.
    pub remediation: Option<String>,
    /// What this run changed (repairs only).
    pub action: Option<String>,
    /// `true` when that change was a repair (not an advisory).
    pub fixed: bool,
}

/// Tab 3's view model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorView {
    /// Tab title.
    pub title: String,
    /// `true` once a document has been folded in.
    pub loaded: bool,
    /// Worst status across the checks.
    pub overall: String,
    /// Checks that passed.
    pub passed: usize,
    /// Checks that warned.
    pub warned: usize,
    /// Checks that failed.
    pub failed: usize,
    /// Checks this run repaired (`자동 복구 N건`).
    pub fixed: usize,
    /// Whether the service ran elevated.
    pub elevated: bool,
    /// Host platform the service reported.
    pub platform: String,
    /// When the service generated the answer.
    pub generated_at_ms: u64,
    /// The checks as the service reported them (fewer when a document is partial).
    pub checks: Vec<DoctorCheckRow>,
    /// Buttons, in draw order.
    pub buttons: Vec<ActionButton>,
    /// Failure of the last run, when it failed.
    pub error: Option<String>,
    /// A non-fatal message about the last run (a declined UAC prompt, a repair still
    /// running). It is a notice, not a failure: nothing was measured, nothing broke.
    pub notice: Option<String>,
    /// How long the last run took.
    pub elapsed: String,
    /// The next run is the repair pass.
    pub repair_pending: bool,
    /// The raw document, kept verbatim for `[진단 JSON 내보내기]`.
    pub raw_json: String,
    /// Where the last export went.
    pub last_export: Option<String>,
    /// Where the last support bundle went (`[지원 번들 내보내기]`, hardening wave 8).
    pub last_bundle: Option<String>,
    /// Secret fields the bundle replaced with masks (the values themselves never leave the
    /// machine). Reported next to the folder so "0건" is a visible result, not a silence.
    pub last_bundle_redacted: u64,
}

impl Default for DoctorView {
    fn default() -> Self {
        Self::new()
    }
}

impl DoctorView {
    /// An empty tab: the known slot names, no data.
    pub fn new() -> Self {
        let mut view = Self {
            title: TITLE.to_string(),
            loaded: false,
            overall: "WARN".to_string(),
            passed: 0,
            warned: 0,
            failed: 0,
            fixed: 0,
            elevated: false,
            platform: String::new(),
            generated_at_ms: 0,
            checks: Vec::new(),
            buttons: Vec::new(),
            error: None,
            notice: None,
            elapsed: String::new(),
            repair_pending: false,
            raw_json: String::new(),
            last_export: None,
            last_bundle: None,
            last_bundle_redacted: 0,
        };
        view.rebuild_buttons();
        view
    }

    /// Replaces the view with a parsed `--doctor --json` document.
    pub fn from_document(document: &Value, elapsed: String) -> Self {
        let mut view = Self::new();
        view.loaded = true;
        view.elapsed = elapsed;
        view.overall = text(document, "overall").unwrap_or_else(|| "WARN".to_string());
        view.passed = number(document, "passed");
        view.warned = number(document, "warned");
        view.failed = number(document, "failed");
        view.elevated = document
            .get("elevated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        view.platform = text(document, "platform").unwrap_or_default();
        view.generated_at_ms = document
            .get("generated_at_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        view.checks = document
            .get("checks")
            .and_then(Value::as_array)
            .map(|checks| {
                checks
                    .iter()
                    .map(|check| {
                        let status = text(check, "status").unwrap_or_else(|| "WARN".to_string());
                        let id = text(check, "id").unwrap_or_default();
                        let action = text(check, "action");
                        // A document from a service older than this tray has no `fixed`
                        // field; its repaired checks always say so at the start of `action`
                        // ("FIXED: …"), so the count still works against an old binary.
                        let fixed =
                            check
                                .get("fixed")
                                .and_then(Value::as_bool)
                                .unwrap_or_else(|| {
                                    action
                                        .as_deref()
                                        .is_some_and(|action| action.starts_with("FIXED"))
                                });
                        DoctorCheckRow {
                            title: title_for(&id, text(check, "title")),
                            id,
                            detail: text(check, "detail").unwrap_or_default(),
                            badge: Badge::of_status(&status),
                            status,
                            remediation: text(check, "remediation"),
                            action,
                            fixed,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        // The summary count is the service's own (it knows which actions were repairs); a
        // document that predates the field is counted from the rows instead.
        view.fixed = document
            .get("fixed")
            .and_then(Value::as_u64)
            .map(|count| count as usize)
            .unwrap_or_else(|| view.checks.iter().filter(|check| check.fixed).count());
        view.raw_json = serde_json::to_string_pretty(document).unwrap_or_default();
        view.rebuild_buttons();
        view
    }

    /// Records a failed run.
    pub fn failed(error: String) -> Self {
        let mut view = Self::new();
        view.error = Some(error);
        view.rebuild_buttons();
        view
    }

    /// Marks whether the next run repairs.
    pub fn set_repair_pending(&mut self, repair: bool) {
        self.repair_pending = repair;
    }

    /// Records a non-fatal notice about the last run (hardening wave 13).
    ///
    /// `None` clears it. A new document's [`DoctorView::from_document`] starts without one, so
    /// a stale "승인을 취소했습니다" can never sit under a fresh report.
    pub fn set_notice(&mut self, notice: Option<String>) {
        self.notice = notice;
    }

    /// The notice line, for the panel and the dump.
    pub fn notice_line(&self) -> Option<String> {
        self.notice.clone()
    }

    /// One-line result for the footer.
    pub fn summary_line(&self) -> String {
        if let Some(error) = &self.error {
            return format!("자가진단 실행 실패: {error}");
        }
        if let Some(notice) = &self.notice {
            return notice.clone();
        }
        if !self.loaded {
            return "자가진단을 아직 실행하지 않았습니다.".to_string();
        }
        let mut line = format!(
            "자가진단 {} — PASS {} · WARN {} · FAIL {}",
            self.overall, self.passed, self.warned, self.failed
        );
        if self.fixed > 0 {
            line.push_str(&format!(" · 자동 복구 {}건", self.fixed));
        }
        if !self.elapsed.is_empty() {
            line.push_str(&format!(" ({})", self.elapsed));
        }
        line
    }

    /// `자동 복구 N건 …` — the auto-fix line the panel shows and the dump carries.
    ///
    /// `None` before a run: a number nobody measured is worse than no number.
    pub fn fixed_line(&self) -> Option<String> {
        if !self.loaded {
            return None;
        }
        Some(if self.fixed > 0 {
            format!(
                "자동 복구 {}건 — 이번 실행에서 고친 항목입니다.",
                self.fixed
            )
        } else {
            "자동 복구 0건 — 고칠 것이 없었습니다.".to_string()
        })
    }

    /// Where the export went, for the action bar.
    pub fn export_line(&self) -> Option<String> {
        self.last_export
            .as_ref()
            .map(|path| format!("진단 JSON: {path}"))
    }

    /// Where the last support bundle went, for the action bar.
    ///
    /// One method for both callers: the window folds a finished job in through it, and
    /// `--print-support-bundle` prints the same line, so the headless dump cannot drift from
    /// what the panel shows (hardening wave 18).
    pub fn record_bundle(&mut self, directory: &str, redacted: u64) {
        self.last_bundle = Some(directory.to_string());
        self.last_bundle_redacted = redacted;
    }

    /// Where the last support bundle went, for the action bar.
    pub fn bundle_line(&self) -> Option<String> {
        self.last_bundle.as_ref().map(|path| {
            if self.last_bundle_redacted > 0 {
                format!(
                    "지원 번들: {path} (비밀값 마스킹 {}건)",
                    self.last_bundle_redacted
                )
            } else {
                format!("지원 번들: {path}")
            }
        })
    }

    /// Writes the last document next to the user's other BlackWall data.
    pub fn export(&mut self) -> Result<PathBuf, String> {
        if self.raw_json.is_empty() {
            return Err("내보낼 진단 결과가 없습니다. 먼저 점검을 실행해 주십시오.".to_string());
        }
        let path = export_to(&export_dir(), &self.raw_json, now_ms())?;
        self.last_export = Some(path.display().to_string());
        Ok(path)
    }

    /// The checks in the order this tab draws them: [`CHECK_IDS`] first (missing ones shown as
    /// `미확인` so the layout is stable before the first run), then anything else the service
    /// reported that this build does not know — appended, in the document's own order.
    ///
    /// Appending is what makes a new service check visible in a tray from before it existed
    /// instead of being counted in the summary and invisible in the list (KH-074).
    pub fn ordered_checks(&self) -> Vec<DoctorCheckRow> {
        let mut rows: Vec<DoctorCheckRow> = CHECK_IDS
            .iter()
            .map(|id| {
                self.checks
                    .iter()
                    .find(|check| check.id == *id)
                    .cloned()
                    .unwrap_or_else(|| DoctorCheckRow {
                        id: (*id).to_string(),
                        title: id_title(id).to_string(),
                        detail: "아직 점검하지 않았습니다.".to_string(),
                        status: "WARN".to_string(),
                        badge: Badge::new("미확인", Tone::Neutral),
                        remediation: None,
                        action: None,
                        fixed: false,
                    })
            })
            .collect();
        for check in &self.checks {
            if !CHECK_IDS.contains(&check.id.as_str()) {
                rows.push(check.clone());
            }
        }
        rows
    }

    /// Tab 3 as `--print-doctor` prints it.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("title={}\n", self.title));
        out.push_str(&format!("loaded={}\n", self.loaded));
        out.push_str(&format!(
            "doctor overall={} checks={} passed={} warned={} failed={} fixed={} elevated={} platform={}\n",
            self.overall,
            self.checks.len(),
            self.passed,
            self.warned,
            self.failed,
            self.fixed,
            self.elevated,
            if self.platform.is_empty() {
                "unknown"
            } else {
                &self.platform
            }
        ));
        out.push_str(&format!(
            "summary={}\n",
            super::one_line(&self.summary_line())
        ));
        if let Some(fixed) = self.fixed_line() {
            out.push_str(&format!("fixed_line={}\n", super::one_line(&fixed)));
        }
        if let Some(bundle) = self.bundle_line() {
            out.push_str(&format!("bundle_line={}\n", super::one_line(&bundle)));
        }
        for check in &self.checks {
            out.push_str(&format!(
                "check id={} status={} badge={} tone={} title={}",
                check.id,
                check.status,
                check.badge.text,
                check.badge.tone.name(),
                super::one_line(&check.title)
            ));
            super::push_field(&mut out, "detail", Some(&check.detail));
            super::push_field(&mut out, "remediation", check.remediation.as_deref());
            if check.fixed {
                out.push_str(" fixed=true");
            }
            super::push_field(&mut out, "action", check.action.as_deref());
            out.push('\n');
        }
        if self.checks.is_empty() {
            out.push_str("check none\n");
        }
        for button in &self.buttons {
            out.push_str(&format!(
                "button id={} enabled={} label={}\n",
                button.id,
                button.enabled,
                super::one_line(&button.label)
            ));
        }
        if let Some(notice) = self.notice_line() {
            out.push_str(&format!("notice={}\n", super::one_line(&notice)));
        }
        super::push_field(&mut out, "error", self.error.as_deref());
        if out.ends_with(' ') {
            out.pop();
        }
        out
    }

    fn rebuild_buttons(&mut self) {
        self.buttons = vec![
            ActionButton::new(
                "dashboard:doctor_rescan",
                "[전체 다시 점검]",
                true,
                DashboardAction::DoctorRescan,
                Tone::Accent,
            ),
            ActionButton::new(
                "dashboard:doctor_repair",
                "[손상 파일 자동 복구]",
                true,
                DashboardAction::DoctorRepair,
                Tone::Warn,
            ),
            ActionButton::new(
                "dashboard:doctor_export",
                "[진단 JSON 내보내기]",
                self.loaded,
                DashboardAction::DoctorExport,
                Tone::Neutral,
            ),
            ActionButton::new(
                "dashboard:doctor_support_bundle",
                "[지원 번들 내보내기]",
                self.loaded,
                DashboardAction::DoctorSupportBundle,
                Tone::Neutral,
            ),
            ActionButton::new(
                "dashboard:close",
                "[닫기]",
                true,
                DashboardAction::Close,
                Tone::Neutral,
            ),
        ];
    }
}

/// Korean title of a check: the dashboard's own naming, because the approved screen is
/// Korean and the service reports English. A check this build does not know keeps whatever
/// the service called it, so a new check is never labelled "unknown".
pub fn title_for(id: &str, service_title: Option<String>) -> String {
    let korean = id_title(id);
    if korean == "알 수 없는 점검" {
        service_title
            .filter(|title| !title.is_empty())
            .unwrap_or_else(|| id.to_string())
    } else {
        korean.to_string()
    }
}

/// Korean title for a check the service did not report yet.
pub fn id_title(id: &str) -> &'static str {
    match id {
        "kernel-port" => "커널 필터 포트 (BlackWallFltPort)",
        "etw" => "ETW 실시간 세션 (Kernel-Process/File)",
        "intel-db" => "위협 인텔 DB (intel.db WAL)",
        "config-json" => "화이트리스트 / 디코이 레지스트리",
        "font" => "대시보드 한글 폰트 (malgun.ttf)",
        "data-dir" => "데이터 폴더 (%ProgramData%\\BlackWall)",
        "driver-staging" => "서명 드라이버 스테이징",
        "isolation-state" => "네트워크 격리 상태 (잔여 필터)",
        "retention" => "장기 운용 저장소 (로그·격리 폴더)",
        "startup-lock" => "중복 기동 잠금 (다른 서비스)",
        "intel-rules" => "YARA 룰 번들 (활성 · 자기 치유)",
        "service-recovery" => "서비스 장애 복구 (SCM 재시작 사다리)",
        "firewall-engine" => "방화벽 엔진 (BFE · WFP 집행)",
        "crash-loop" => "서비스 크래시 이력 (반복 재기동)",
        "ipc-pipe" => "IPC 파이프 소유권 (사칭 감지)",
        _ => "알 수 없는 점검",
    }
}

/// Folder exports go to (`%LOCALAPPDATA%\BlackWall\exports`).
///
/// Decided in [`crate::paths`] together with every other folder the tray creates: a standard
/// user cannot write under `%ProgramData%`, so an export there would fail with
/// `ACCESS_DENIED` exactly when the user is collecting evidence for a support request.
pub fn export_dir() -> PathBuf {
    crate::paths::exports_dir()
}

/// Writes `document` into `dir` as `doctor-YYYYMMDD-HHMMSS.json`.
pub fn export_to(dir: &Path, document: &str, now_ms: u64) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    let path = dir.join(format!("{}.json", export_stem(now_ms)));
    std::fs::write(&path, document).map_err(|err| format!("{}: {err}", path.display()))?;
    Ok(path)
}

/// Folder support bundles are created in (`%LOCALAPPDATA%\BlackWall\support`).
///
/// The bundle command appends `blackwall-support-<stamp>` itself, so this is the parent.
pub fn support_bundle_dir() -> PathBuf {
    crate::paths::support_dir()
}

/// `doctor-20261212-175834` for a Unix epoch millisecond stamp (UTC).
pub fn export_stem(now_ms: u64) -> String {
    let (year, month, day, hour, minute, second) = civil_utc(now_ms);
    format!("doctor-{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

/// Current Unix epoch milliseconds.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Split a Unix epoch millisecond stamp into UTC calendar fields.
///
/// `std` has no calendar, and a time zone would make the file name depend on the host, so the
/// export stamp is UTC and says so in the docs (KH-050: no host assumptions).
fn civil_utc(now_ms: u64) -> (i64, u32, u32, u32, u32, u32) {
    let seconds = (now_ms / 1_000) as i64;
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    (
        year,
        month,
        day,
        (rest / 3_600) as u32,
        ((rest % 3_600) / 60) as u32,
        (rest % 60) as u32,
    )
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 → (year, month, day).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn text(document: &Value, key: &str) -> Option<String> {
    document
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn number(document: &Value, key: &str) -> usize {
    document.get(key).and_then(Value::as_u64).unwrap_or(0) as usize
}

/// Draws tab 3 (Windows only; the model above holds every rule).
#[cfg(windows)]
pub fn draw(ui: &mut eframe::egui::Ui, view: &DoctorView) {
    use eframe::egui::{self, Margin, RichText, Stroke};

    use crate::dashboard::{rgb, theme};

    egui::Frame::none()
        .fill(rgb(theme::PANEL))
        .stroke(Stroke::new(1.0_f32, rgb(theme::LINE)))
        .rounding(8.0)
        .inner_margin(Margin::same(12.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let title = if view.loaded {
                format!(
                    "자가진단 및 예상 오류 자동 대응 (--doctor) · {}",
                    view.overall
                )
            } else {
                "자가진단 및 예상 오류 자동 대응 (--doctor)".to_string()
            };
            ui.label(RichText::new(title).size(13.0).color(rgb(theme::TEXT)));
            ui.label(
                RichText::new(
                    "원도우 실기 투입 전 환경·권한·DB 손상·폴백 경로를 한 번에 점검합니다.",
                )
                .size(11.5)
                .color(rgb(theme::MUTED)),
            );
            ui.add_space(8.0);

            for check in view.ordered_checks() {
                egui::Frame::none()
                    .fill(rgb(theme::CARD))
                    .stroke(Stroke::new(1.0_f32, rgb(theme::LINE)))
                    .rounding(6.0)
                    .inner_margin(Margin::same(8.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(&check.title)
                                        .size(12.5)
                                        .color(rgb(theme::TEXT)),
                                );
                                ui.label(
                                    RichText::new(&check.detail)
                                        .size(11.0)
                                        .color(rgb(theme::MUTED)),
                                );
                                if let Some(remediation) = &check.remediation {
                                    ui.label(
                                        RichText::new(format!("→ {remediation}"))
                                            .size(11.0)
                                            .color(rgb(super::Tone::Warn.rgb())),
                                    );
                                }
                                if let Some(action) = &check.action {
                                    ui.label(
                                        RichText::new(format!("✔ {action}"))
                                            .size(11.0)
                                            .color(rgb(super::Tone::Good.rgb())),
                                    );
                                }
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    super::badge(ui, &check.badge);
                                },
                            );
                        });
                    });
                ui.add_space(6.0);
            }

            // `자동 복구 N건` — the number the summary and `--print-doctor` carry, shown as
            // its own line so the user sees what the repair pass actually changed.
            if let Some(text) = view.fixed_line() {
                let tone = if view.fixed > 0 {
                    super::Tone::Good
                } else {
                    super::Tone::Neutral
                };
                ui.label(RichText::new(text).size(11.5).color(rgb(tone.rgb())));
                ui.add_space(6.0);
            }
            if let Some(error) = &view.error {
                ui.label(
                    RichText::new(error)
                        .size(11.5)
                        .color(rgb(super::Tone::Bad.rgb())),
                );
            }
            // A notice is amber, not red: a declined UAC prompt changed nothing.
            if let Some(notice) = &view.notice {
                ui.label(
                    RichText::new(notice)
                        .size(11.5)
                        .color(rgb(super::Tone::Warn.rgb())),
                );
            }
            if let Some(export) = view.export_line() {
                ui.label(RichText::new(export).size(11.0).color(rgb(theme::MUTED)));
            }
            if let Some(bundle) = view.bundle_line() {
                ui.label(RichText::new(bundle).size(11.0).color(rgb(theme::MUTED)));
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document() -> Value {
        serde_json::json!({
            "schema_version": 1,
            "generated_at_ms": 1_765_500_000_000u64,
            "platform": "windows",
            "elevated": true,
            "overall": "WARN",
            "passed": 5,
            "warned": 2,
            "failed": 0,
            "checks": [
                {"id": "kernel-port", "title": "커널 필터 포트", "status": "WARN",
                 "detail": "드라이버 미로드", "remediation": "MSI 설치"},
                {"id": "etw", "title": "ETW 실시간 세션", "status": "PASS", "detail": "승격 토큰"},
                {"id": "intel-db", "title": "위협 인텔 DB", "status": "PASS", "detail": "quick_check ok"},
                {"id": "config-json", "title": "화이트리스트", "status": "PASS", "detail": "스키마 정상"},
                {"id": "font", "title": "한글 폰트", "status": "PASS", "detail": "malgun.ttf"},
                {"id": "data-dir", "title": "데이터 폴더", "status": "PASS", "detail": "쓰기 가능"},
                {"id": "driver-staging", "title": "드라이버 스테이징", "status": "WARN",
                 "detail": "Program Files 확인 불가", "remediation": "설치 확인"}
            ]
        })
    }

    #[test]
    fn a_document_becomes_seven_checks_with_badges() {
        let view = DoctorView::from_document(&document(), "0.4s".to_string());
        assert!(view.loaded);
        assert_eq!(view.overall, "WARN");
        assert_eq!(view.checks.len(), 7);
        assert_eq!(view.passed, 5);
        assert_eq!(view.warned, 2);
        assert!(view.elevated);
        assert_eq!(view.platform, "windows");

        let kernel = view
            .checks
            .iter()
            .find(|c| c.id == "kernel-port")
            .expect("kernel");
        assert_eq!(kernel.badge, Badge::new("WARN", Tone::Warn));
        assert_eq!(kernel.remediation.as_deref(), Some("MSI 설치"));
        let etw = view.checks.iter().find(|c| c.id == "etw").expect("etw");
        assert_eq!(etw.badge.tone, Tone::Good);
        assert_eq!(etw.badge.text, "PASS");
    }

    #[test]
    fn a_check_this_build_does_not_know_is_appended_not_dropped() {
        // A newer service adds a twelfth check. An older tray must show it — the whole of
        // KH-074 is that a check the summary counts cannot be invisible in the list.
        let mut document = document();
        let checks = document
            .get_mut("checks")
            .and_then(Value::as_array_mut)
            .expect("checks");
        checks.push(serde_json::json!({
            "id": "future-check",
            "title": "A check from a newer service",
            "status": "PASS",
            "detail": "measured",
            "fixed": false
        }));
        let view = DoctorView::from_document(&document, String::new());
        let slots = view.ordered_checks();
        assert_eq!(slots.len(), CHECK_IDS.len() + 1);
        assert_eq!(slots[0].id, "kernel-port", "the known order is unchanged");
        assert_eq!(
            slots.last().map(|slot| slot.id.as_str()),
            Some("future-check"),
            "the unknown check is at the end, not gone"
        );
        assert_eq!(slots.last().expect("tail").status, "PASS");
        assert!(view
            .render_text()
            .contains("check id=future-check status=PASS"));
    }

    #[test]
    fn the_intel_rules_slot_has_a_korean_title() {
        assert_eq!(id_title("intel-rules"), "YARA 룰 번들 (활성 · 자기 치유)");
        let mut document = document();
        document
            .get_mut("checks")
            .and_then(Value::as_array_mut)
            .expect("checks")
            .push(serde_json::json!({
                "id": "intel-rules",
                "title": "YARA rule bundle",
                "status": "WARN",
                "detail": "tampered",
                "fixed": true
            }));
        let view = DoctorView::from_document(&document, String::new());
        let row = view
            .ordered_checks()
            .into_iter()
            .find(|row| row.id == "intel-rules")
            .expect("intel-rules row");
        assert_eq!(row.title, "YARA 룰 번들 (활성 · 자기 치유)");
        assert_eq!(row.badge.tone, Tone::Warn);
        assert!(row.fixed);
    }

    #[test]
    fn the_bundle_result_carries_the_folder_and_the_masking_count() {
        let mut view = DoctorView::from_document(&document(), String::new());
        view.record_bundle(
            r"C:\Users\me\AppData\Local\BlackWall\support\blackwall-support-20261214-061500",
            3,
        );
        let line = view.bundle_line().expect("a bundle line");
        assert!(line.starts_with("지원 번들: "), "{line}");
        assert!(line.ends_with("(비밀값 마스킹 3건)"), "{line}");
        // The dump carries the same sentence the panel shows, so the smoke can read it.
        assert!(
            view.render_text().contains("bundle_line=지원 번들:"),
            "{}",
            view.render_text()
        );

        // A run that masked nothing says zero rather than going silent, and one line is
        // replaced by the next bundle instead of piling up.
        view.record_bundle(r"C:\Temp\b2", 0);
        assert_eq!(
            view.bundle_line().as_deref(),
            Some(r"지원 번들: C:\Temp\b2")
        );
    }

    #[test]
    fn the_text_dump_is_what_the_smoke_test_reads() {
        let view = DoctorView::from_document(&document(), String::new());
        let text = view.render_text();
        assert!(text.contains("title=자가진단 (--doctor)"), "{text}");
        assert!(
            text.contains(
                "doctor overall=WARN checks=7 passed=5 warned=2 failed=0 fixed=0 elevated=true"
            ),
            "{text}"
        );
        assert!(
            text.contains("check id=kernel-port status=WARN badge=WARN tone=warn"),
            "{text}"
        );
        assert!(
            text.contains("button id=dashboard:doctor_repair enabled=true"),
            "{text}"
        );
        assert!(
            text.contains("button id=dashboard:doctor_export enabled=true"),
            "{text}"
        );
        assert!(
            text.contains("button id=dashboard:doctor_support_bundle enabled=true"),
            "{text}"
        );
        assert!(!text.contains("error="), "{text}");
    }

    #[test]
    fn the_support_bundle_button_waits_for_a_report_and_reports_where_it_went() {
        let mut view = DoctorView::new();
        let button = view
            .buttons
            .iter()
            .find(|button| button.id == "dashboard:doctor_support_bundle")
            .expect("the bundle button exists before the first run");
        assert!(
            !button.enabled,
            "nothing can be bundled before a report exists: {button:?}"
        );
        assert_eq!(view.bundle_line(), None);

        let document = document();
        view = DoctorView::from_document(&document, String::new());
        let button = view
            .buttons
            .iter()
            .find(|button| button.id == "dashboard:doctor_support_bundle")
            .expect("the bundle button");
        assert!(button.enabled);
        assert!(matches!(
            button.action,
            DashboardAction::DoctorSupportBundle
        ));

        view.last_bundle = Some(
            r"C:\Users\me\AppData\Local\BlackWall\support\blackwall-support-20261213-093000"
                .to_string(),
        );
        assert_eq!(
            view.bundle_line().as_deref(),
            Some(
                r"지원 번들: C:\Users\me\AppData\Local\BlackWall\support\blackwall-support-20261213-093000"
            )
        );
        assert!(view.render_text().contains("bundle_line=지원 번들:"));
    }

    #[test]
    fn the_empty_tab_still_shows_every_slot_the_service_reports() {
        let view = DoctorView::new();
        assert!(!view.loaded);
        let slots = view.ordered_checks();
        assert_eq!(slots.len(), CHECK_IDS.len());
        assert_eq!(
            slots.len(),
            15,
            "seven milestone checks, four hardening ones, intel-rules, service-recovery, \
             firewall-engine, crash-loop and ipc-pipe"
        );
        assert_eq!(slots[7].id, "isolation-state");
        assert_eq!(slots[8].id, "retention");
        assert_eq!(slots[9].id, "startup-lock");
        assert_eq!(slots[10].id, "intel-rules");
        assert_eq!(slots[11].id, "service-recovery");
        assert_eq!(slots[12].id, "firewall-engine");
        assert_eq!(slots[13].id, "crash-loop");
        assert_eq!(slots[14].id, "ipc-pipe");
        for slot in &slots {
            assert_ne!(slot.title, "알 수 없는 점검", "{} has no title", slot.id);
        }
        assert_eq!(slots[0].id, "kernel-port");
        assert_eq!(slots[0].badge.text, "미확인");
        assert_eq!(slots[0].badge.tone, Tone::Neutral);
        assert_eq!(
            slots[5].title, "데이터 폴더 (%ProgramData%\\BlackWall)",
            "the slot names are the mockup's"
        );

        let export = view
            .buttons
            .iter()
            .find(|button| button.id == "dashboard:doctor_export")
            .expect("export");
        assert!(!export.enabled, "nothing to export before a run");
        assert!(view.render_text().contains("check none"));
        assert!(
            !view.render_text().contains("fixed_line="),
            "no run, no count"
        );
        assert!(view.fixed_line().is_none());
    }

    #[test]
    fn a_notice_is_not_a_failure_and_a_fresh_report_clears_it() {
        let mut view = DoctorView::from_document(&document(), "0.4s".to_string());
        view.set_notice(Some("관리자 권한 승인을 취소했습니다".to_string()));
        assert!(
            view.summary_line().contains("취소"),
            "{}",
            view.summary_line()
        );
        assert!(view.loaded, "the last real report is still on screen");
        let text = view.render_text();
        assert!(
            text.contains("notice=관리자 권한 승인을 취소했습니다"),
            "{text}"
        );

        // A new document starts clean: a stale notice must never sit under a fresh report.
        let fresh = DoctorView::from_document(&document(), String::new());
        assert!(fresh.notice_line().is_none());
        assert!(!fresh.render_text().contains("notice="));

        // A notice on an empty tab still says something, and is not an error line.
        let mut empty = DoctorView::new();
        empty.set_notice(Some("수리가 계속 진행 중입니다".to_string()));
        assert!(!empty.render_text().contains("error="));
        assert!(empty.summary_line().contains("계속 진행"));
    }

    #[test]
    fn an_unknown_check_keeps_the_service_title() {
        let view = DoctorView::from_document(
            &serde_json::json!({"overall": "WARN", "checks": [
                {"id": "future-check", "title": "Future subsystem", "status": "WARN", "detail": "?"}
            ]}),
            String::new(),
        );
        assert_eq!(view.checks[0].title, "Future subsystem");
        assert_eq!(view.checks[0].badge.text, "WARN");
    }

    #[test]
    fn a_failed_run_keeps_its_reason() {
        let mut view = DoctorView::failed("blackwall-svc.exe: not found".to_string());
        assert!(!view.loaded);
        assert!(view.summary_line().contains("not found"));
        assert!(view.export().is_err(), "nothing to export");
        view.set_repair_pending(true);
        assert!(view.repair_pending);
    }

    #[test]
    fn exporting_writes_the_verbatim_document() {
        let dir = std::env::temp_dir().join(format!(
            "bw_tray_doctor_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut view = DoctorView::from_document(&document(), String::new());
        let path = export_to(&dir, &view.raw_json, 1_765_500_000_000).expect("export");
        assert!(path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .starts_with("doctor-"));
        let written = std::fs::read_to_string(&path).expect("read");
        let parsed: Value = serde_json::from_str(&written).expect("json");
        assert_eq!(parsed["overall"], "WARN");

        // The button path records where it went.
        view.last_export = Some(path.display().to_string());
        assert!(view.export_line().unwrap_or_default().contains("doctor-"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_export_stamp_is_utc_and_sortable() {
        assert_eq!(export_stem(0), "doctor-19700101-000000");
        assert_eq!(export_stem(1_765_500_000_000), "doctor-20251212-004000");
        assert_eq!(export_stem(1_765_534_800_000), "doctor-20251212-102000");
        assert!(export_stem(1_765_500_000_000) < export_stem(1_765_500_001_000));
    }

    #[test]
    fn the_export_default_folder_lives_in_the_user_profile() {
        let dir = export_dir();
        assert!(
            dir.to_string_lossy().contains("BlackWall"),
            "{}",
            dir.display()
        );
        assert!(dir.to_string_lossy().ends_with("exports"));
    }

    #[test]
    fn a_repaired_check_is_counted_and_said_out_loud() {
        let document = serde_json::json!({
            "schema_version": 1,
            "platform": "windows",
            "elevated": true,
            "overall": "WARN",
            "passed": 5,
            "warned": 4,
            "failed": 0,
            "fixed": 2,
            "checks": [
                {"id": "intel-db", "status": "WARN", "detail": "was corrupt",
                 "action": "FIXED: moved the corrupt file to intel.db.corrupt-1", "fixed": true},
                {"id": "isolation-state", "status": "WARN", "detail": "stale marker",
                 "action": "FIXED: removed the finished-isolation marker", "fixed": true},
                {"id": "retention", "status": "WARN", "detail": "over budget",
                 "action": "the service prunes on start-up and every 6 hours"}
            ]
        });
        let view = DoctorView::from_document(&document, "0.5s".to_string());
        assert_eq!(view.fixed, 2, "the service's own count wins");
        assert!(
            view.summary_line().contains("자동 복구 2건"),
            "{}",
            view.summary_line()
        );
        let text = view.render_text();
        assert!(text.contains("fixed=2"), "{text}");
        assert!(
            text.contains("fixed_line=자동 복구 2건 — 이번 실행에서 고친 항목입니다."),
            "{text}"
        );
        assert!(
            text.contains("check id=intel-db status=WARN badge=WARN tone=warn title="),
            "{text}"
        );
        assert!(text.contains(" fixed=true action=FIXED"), "{text}");
        assert!(
            !text.contains("check id=retention status=WARN badge=WARN tone=warn title=장기 운용 저장소 (로그·격리 폴더) detail=over budget fixed=true"),
            "an advisory is not a repair: {text}"
        );

        // A document from an older service has no `fixed` field at all: the rows still
        // carry the truth in "FIXED: …" and the tab must not claim nothing was fixed.
        let legacy = serde_json::json!({
            "overall": "WARN", "passed": 1, "warned": 1, "failed": 0,
            "checks": [
                {"id": "intel-db", "status": "WARN", "detail": "was corrupt",
                 "action": "FIXED: moved the corrupt file to intel.db.corrupt-1"}
            ]
        });
        let legacy_view = DoctorView::from_document(&legacy, String::new());
        assert_eq!(legacy_view.fixed, 1);
        assert!(legacy_view.summary_line().contains("자동 복구 1건"));
        assert!(legacy_view.checks[0].fixed);
    }
}
