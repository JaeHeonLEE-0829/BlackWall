//! Tab 1 — `보호 상태 · 위협 대응`: the screen the user opens when something happened.
//!
//! ```text
//! ┌ 위협 배너 (동결된 프로세스가 있을 때만) ────────────────────────────────┐
//! │ 위협 탐지 및 즉시 동결 완료 — sim.exe (PID 14820)          [동결됨]      │
//! │ 점수 125 / 치명적 · 카나리 변조 시도 ×3 · 덤프 1.4 MB · 추출 키 1건      │
//! ├ 2×2 상태 카드 ──────────────────────────────────────────────────────┤
//! │ 커널 미니필터 [PASS]   │ ETW & 디코이 워치독 [정상]                    │
//! │ 위협 인텔 & TLS [정상] │ 호스트 네트워크 상태 [격리 대기]              │
//! ├ 최근 탐지 사건 및 대응 타임라인 ─────────────────────────────────────┤
//! └ [오탐: 재개] [프로세스 종료] [호스트 전체 격리] [추출 키로 파일 복구 →] [닫기] ┘
//! ```
//!
//! The cards are doctor facts, the banner and the timeline are `incident.json` facts, and the
//! counts come from the live status snapshot, so nothing on this screen is a guess:
//!
//! | element | source |
//! | :--- | :--- |
//! | banner, timeline | `<quarantine>\incident.json` (written at freeze time) |
//! | 커널/ETW/인텔 cards | `blackwall-svc --doctor --json` (missing until the tab runs) |
//! | 네트워크 card | `StatusSnapshot.host_isolated` and the frozen list |
//! | `status …` rows | `StatusSnapshot` (the compact numbers the smoke test asserts) |

#![cfg_attr(not(windows), allow(dead_code))]

use blackwall_core::ipc::StatusSnapshot;

use super::doctor::DoctorView;
use super::incident::IncidentSummary;
use super::recover::RecoverView;
use super::update::{self, UpdateButton};
use super::{
    format_duration, incident, ActionButton, Badge, DashboardAction, IncidentRow, StatusRow, Tab,
    Tone, TITLE,
};
use crate::model::{image_name, TrayState};

/// The threat banner above the cards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatBanner {
    /// Process ID.
    pub pid: u32,
    /// Executable file name.
    pub image: String,
    /// Score at freeze time.
    pub score: u32,
    /// Headline sentence.
    pub headline: String,
    /// What was measured, in one line.
    pub detail: String,
    /// Freeze state pill.
    pub badge: Badge,
    /// An extra explanation the user needs to understand the freeze (today: the allowlist
    /// digest mismatch that let an allowed program be frozen anyway).
    pub note: Option<String>,
}

/// One of the four status cards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusCard {
    /// Stable id (`kernel-filter`, `etw-decoy`, `intel-tls`, `host-network`).
    pub id: &'static str,
    /// Card title.
    pub title: String,
    /// What the card measured.
    pub detail: String,
    /// State pill.
    pub badge: Badge,
}

/// One row of the response timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineRow {
    /// `+0ms`, `+33ms` or empty when the incident did not record a per-step time.
    pub at: String,
    /// What happened.
    pub text: String,
    /// Right-hand value (`점수 +125`, `PID 14820`, `1.4 MB`).
    pub value: String,
    /// Colour intent.
    pub tone: Tone,
}

/// Everything tab 1 draws, as plain data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardView {
    /// Title bar text.
    pub title: String,
    /// One-line summary (the tray's status line).
    pub summary: String,
    /// The tab strip, with `overview` active.
    pub tabs: Vec<(Tab, bool)>,
    /// The threat banner, when a process is frozen.
    pub banner: Option<ThreatBanner>,
    /// Compact numbers (smoke test + uptime/version).
    pub status_rows: Vec<StatusRow>,
    /// The 2×2 cards.
    pub cards: Vec<StatusCard>,
    /// Recent incidents, newest first.
    pub incidents: Vec<IncidentRow>,
    /// The response timeline of the newest incident.
    pub timeline: Vec<TimelineRow>,
    /// The one-click program-update button and its caption.
    pub update: UpdateButton,
    /// Buttons, in draw order.
    pub buttons: Vec<ActionButton>,
    /// Result of the last action the user pressed.
    pub last_result: Option<String>,
    /// Last transport error, when the service could not be reached.
    pub error: Option<String>,
}

impl DashboardView {
    /// Quarantine folder of the newest incident, when known.
    pub fn newest_quarantine(&self) -> Option<String> {
        self.incidents.first().and_then(IncidentRow::quarantine_dir)
    }

    /// Plain-text rendering used by `--print-dashboard` (and by the smoke script).
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("title={}\n", self.title));
        out.push_str(&format!("summary={}\n", super::one_line(&self.summary)));
        for (tab, active) in &self.tabs {
            out.push_str(&format!(
                "tab id={} active={} label={}\n",
                tab.id(),
                active,
                tab.label()
            ));
        }
        if let Some(banner) = &self.banner {
            out.push_str(&format!(
                "banner pid={} image={} score={} badge={} tone={}",
                banner.pid,
                super::one_line(&banner.image),
                banner.score,
                banner.badge.text,
                banner.badge.tone.name()
            ));
            super::push_field(&mut out, "headline", Some(&banner.headline));
            super::push_field(&mut out, "detail", Some(&banner.detail));
            super::push_field(&mut out, "note", banner.note.as_deref());
            out.push('\n');
        } else {
            out.push_str("banner none\n");
        }
        for row in &self.status_rows {
            out.push_str(&format!(
                "status id={} tone={} value={}\n",
                super::slug(&row.label),
                row.tone.name(),
                super::one_line(&row.value)
            ));
        }
        for card in &self.cards {
            out.push_str(&format!(
                "card id={} badge={} tone={} title={}",
                card.id,
                card.badge.text,
                card.badge.tone.name(),
                super::one_line(&card.title)
            ));
            super::push_field(&mut out, "detail", Some(&card.detail));
            out.push('\n');
        }
        if self.incidents.is_empty() {
            out.push_str("incident none\n");
        } else {
            for row in &self.incidents {
                out.push_str(&format!(
                    "incident pid={} score={} image={} frozen_at_ms={}",
                    row.pid, row.score, row.image, row.frozen_at_ms
                ));
                super::push_field(&mut out, "quarantine", row.quarantine_dir().as_deref());
                super::push_field(&mut out, "dump", row.dump_path.as_deref());
                out.push('\n');
            }
        }
        for (index, row) in self.timeline.iter().enumerate() {
            out.push_str(&format!(
                "timeline step={} at={} tone={} text={}",
                index + 1,
                if row.at.is_empty() { "-" } else { &row.at },
                row.tone.name(),
                super::one_line(&row.text)
            ));
            super::push_field(&mut out, "value", Some(&row.value));
            out.push('\n');
        }
        if self.timeline.is_empty() {
            out.push_str("timeline none\n");
        }
        out.push_str(&format!(
            "update id={} state={} tone={} enabled={} label={} detail={}\n",
            self.update.id,
            self.update.state.wire_name(),
            self.update.tone.name(),
            self.update.enabled,
            super::one_line(&self.update.label),
            super::one_line(&self.update.detail)
        ));
        for button in &self.buttons {
            out.push_str(&format!(
                "button id={} enabled={} label={}\n",
                button.id,
                button.enabled,
                super::one_line(&button.label)
            ));
        }
        super::push_field(&mut out, "last_result", self.last_result.as_deref());
        super::push_field(&mut out, "error", self.error.as_deref());
        if out.ends_with(' ') {
            out.pop();
        }
        out
    }
}

/// The other tabs' data, when the caller has it (the window keeps it; the headless dump
/// passes only what it read).
#[derive(Debug, Clone, Copy, Default)]
pub struct DashboardInputs<'a> {
    /// `incident.json` of the newest freeze, when it could be read.
    pub incident: Option<&'a IncidentSummary>,
    /// The last `--doctor` answer.
    pub doctor: Option<&'a DoctorView>,
    /// The last recovery run.
    pub recover: Option<&'a RecoverView>,
}

/// Builds tab 1 from the snapshot plus whatever else is loaded.
pub fn build_view_with(state: &TrayState, inputs: &DashboardInputs<'_>) -> DashboardView {
    let status = state.status.as_ref();
    let frozen = status
        .map(|snapshot| snapshot.frozen_processes.len())
        .unwrap_or(0);
    // Issue #35: a record whose suspend failed and whose WFP block is the only containment.
    let network_only = status
        .map(|snapshot| {
            snapshot
                .frozen_processes
                .iter()
                .filter(|process| !process.suspended)
                .count()
        })
        .unwrap_or(0);
    let suspended = frozen.saturating_sub(network_only);
    // Hardening wave 18: a reply that left records out says so (`frozen_truncated`), so the
    // card must not present the shorter list as the whole incident.
    let truncated = status
        .map(|snapshot| snapshot.frozen_truncated)
        .unwrap_or(0);

    let protection = if !state.connected {
        StatusRow {
            label: "보호 상태".to_string(),
            value: "서비스 연결 안 됨".to_string(),
            tone: Tone::Warn,
        }
    } else if frozen > 0 && network_only == 0 {
        StatusRow {
            label: "보호 상태".to_string(),
            value: format!("보호 중 — 위협 {frozen}건 동결"),
            tone: Tone::Bad,
        }
    } else if frozen > 0 && suspended == 0 {
        StatusRow {
            label: "보호 상태".to_string(),
            value: format!("보호 중 — 위협 {network_only}건 네트워크 차단(동결 실패)"),
            tone: Tone::Bad,
        }
    } else if frozen > 0 {
        StatusRow {
            label: "보호 상태".to_string(),
            value: format!("보호 중 — 위협 {suspended}건 동결 · {network_only}건 네트워크 차단"),
            tone: Tone::Bad,
        }
    } else if state.reports_unprotected() {
        // The pipe answered with its placeholder (`protected: false`): nothing vouches for it.
        StatusRow {
            label: "보호 상태".to_string(),
            value: "보호 확인 안 됨 — 서비스가 보호를 보고하지 않음".to_string(),
            tone: Tone::Warn,
        }
    } else {
        StatusRow {
            label: "보호 상태".to_string(),
            value: "보호 중".to_string(),
            tone: Tone::Good,
        }
    };

    let frozen_value = if network_only == 0 {
        if truncated > 0 {
            format!("{frozen}건 (일부 생략 {truncated}건)")
        } else {
            format!("{frozen}건")
        }
    } else if suspended == 0 {
        format!("{network_only}건 네트워크 차단(동결 실패)")
    } else {
        format!("{suspended}건 동결 · {network_only}건 네트워크 차단")
    };
    let mut status_rows = vec![
        protection,
        StatusRow {
            label: "동결된 프로세스".to_string(),
            value: frozen_value,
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

    let incidents = incidents_of(status);
    let banner = incidents
        .first()
        .map(|row| banner_for(row, inputs.incident));
    let timeline = timeline_for(incidents.first(), inputs.incident);
    let cards = cards_for(state, inputs.doctor);

    let target = incidents.first();
    let target_pid = target.map(|row| row.pid);
    let quarantine = target.and_then(IncidentRow::quarantine_dir);
    // The one button that is about the allowlist rather than the process: it exists only when
    // the newest incident says a path the user had approved is now a different binary.
    // Leaving it enabled with no path to remove would be a button that lies (KH-052).
    let allowlist_entry = inputs
        .incident
        .and_then(|incident| incident.allowlist.as_ref())
        .filter(|row| row.is_hash_mismatch() && !row.image_path.is_empty());
    let buttons = vec![
        ActionButton::new(
            format!("dashboard:resume:{}", target_pid.unwrap_or(0)),
            // The banner names the process, so the action bar keeps the short label the
            // approved mockup shows; five buttons and a long image name do not fit in 880px.
            // An isolate-only record (issue #35) says what the same action does to it: lift
            // the WFP block (there is nothing suspended to resume).
            if target.is_some_and(|row| !row.suspended) {
                "격리 해제".to_string()
            } else {
                "오탐: 재개".to_string()
            },
            target.is_some() && state.connected,
            DashboardAction::Resume {
                pid: target_pid.unwrap_or(0),
            },
            Tone::Good,
        ),
        ActionButton::new(
            format!("dashboard:terminate:{}", target_pid.unwrap_or(0)),
            "프로세스 종료".to_string(),
            target.is_some() && state.connected,
            DashboardAction::Terminate {
                pid: target_pid.unwrap_or(0),
            },
            Tone::Bad,
        ),
        // Hardening wave 14: the honest second half of the "hash mismatch" banner. The user
        // who decides "this is not an update, do not resume it" gets a button that removes the
        // stale approval, instead of a `blackwall-svc --allowlist-remove` line to retype with
        // administrator rights.
        ActionButton::new(
            format!("dashboard:allowlist-remove:{}", target_pid.unwrap_or(0)),
            "허용 목록에서 제거".to_string(),
            allowlist_entry.is_some() && state.connected,
            DashboardAction::RemoveFromAllowlist {
                image: allowlist_entry
                    .map(|row| row.image_path.clone())
                    .unwrap_or_default(),
            },
            Tone::Warn,
        ),
        ActionButton::new(
            "dashboard:host_toggle",
            if state.host_isolated() {
                "호스트 격리 해제".to_string()
            } else {
                "호스트 전체 격리".to_string()
            },
            state.connected,
            DashboardAction::SetHostIsolation {
                isolate: !state.host_isolated(),
            },
            Tone::Warn,
        ),
        ActionButton::new(
            format!("dashboard:recover:{}", target_pid.unwrap_or(0)),
            recover_label(inputs.recover),
            true,
            DashboardAction::OpenRecover {
                incident: quarantine,
            },
            Tone::Accent,
        ),
        ActionButton::new(
            "dashboard:close",
            "닫기",
            true,
            DashboardAction::Close,
            Tone::Neutral,
        ),
    ];

    let update_state = update::from_app_update(state.app_update.as_ref());
    let update = update::button_for(&update_state, &update::current_version(state));

    DashboardView {
        title: TITLE.to_string(),
        summary: state.status_line(),
        tabs: Tab::ALL
            .iter()
            .map(|tab| (*tab, *tab == Tab::Overview))
            .collect(),
        banner,
        status_rows,
        cards,
        incidents,
        timeline,
        update,
        buttons,
        last_result: state.last_result.clone(),
        error: state.last_error.clone(),
    }
}

/// The recovery button: the wizard's own count once it has run, so the first tab says how
/// much there is to save before the user leaves it.
fn recover_label(recover: Option<&RecoverView>) -> String {
    match recover {
        Some(view) if view.loaded && view.verified + view.probable > 0 => format!(
            "추출 키로 파일 복구 → ({}건)",
            view.verified + view.probable
        ),
        _ => "추출 키로 파일 복구 →".to_string(),
    }
}

/// The frozen list, newest first, with the dump and its quarantine folder.
fn incidents_of(status: Option<&StatusSnapshot>) -> Vec<IncidentRow> {
    let mut rows: Vec<IncidentRow> = status
        .map(|snapshot| {
            snapshot
                .frozen_processes
                .iter()
                .map(|process| IncidentRow {
                    pid: process.pid,
                    image: image_name(&process.image_path),
                    score: process.score,
                    // The service names the folder when it wrote an incident; older snapshots
                    // only carry the dump path, whose parent is the folder (issue #35).
                    quarantine: process.quarantine_dir.clone().or_else(|| {
                        incident::quarantine_dir_of(process.dump_path.as_deref())
                            .map(|path| path.display().to_string())
                    }),
                    dump_path: process.dump_path.clone(),
                    frozen_at_ms: process.frozen_at_ms,
                    suspended: process.suspended,
                })
                .collect()
        })
        .unwrap_or_default();
    rows.sort_by_key(|row| std::cmp::Reverse(row.frozen_at_ms));
    rows
}

/// The banner: freeze, dump and key state of the newest freeze.
fn banner_for(row: &IncidentRow, incident: Option<&IncidentSummary>) -> ThreatBanner {
    match incident.filter(|incident| incident.pid == row.pid) {
        Some(incident) => ThreatBanner {
            pid: row.pid,
            image: incident.image_name(),
            score: row.score,
            headline: format!(
                "{} — {} (PID {})",
                if incident.frozen {
                    "위협 탐지 및 즉시 동결 완료"
                } else if incident.network_isolated {
                    "위협 탐지 — 동결 실패, 네트워크 차단"
                } else {
                    "위협 탐지 — 동결 불완전"
                },
                row.image,
                row.pid
            ),
            detail: if !incident.frozen && incident.network_isolated {
                // Nothing was frozen, so there is no dump or key scan to report: say what
                // actually contained the process (issue #35).
                format!(
                    "점수 {} / {} · {} · 아웃바운드 차단됨(동결 실패) · [격리 해제]로 차단을 풀 수 있습니다",
                    incident.score,
                    incident.severity_label(),
                    incident.signal_summary()
                )
            } else {
                format!(
                    "점수 {} / {} · {} · {} · {}",
                    incident.score,
                    incident.severity_label(),
                    incident.signal_summary(),
                    incident.dump_label(),
                    incident.key_label()
                )
            },
            badge: Badge::new(
                incident.freeze_label(),
                if incident.frozen {
                    Tone::Bad
                } else {
                    Tone::Warn
                },
            ),
            // The allowlist reason outranks the general explanation: it is the unusual case
            // and it carries the action the user has to take. Otherwise the banner says why
            // the score justified the freeze (score_breakdown, hardening wave 8).
            note: match (&incident.allowlist, incident.why_line()) {
                (Some(row), _) => Some(row.banner_note()),
                (None, why) => why,
            },
        },
        None => ThreatBanner {
            pid: row.pid,
            image: row.image.clone(),
            score: row.score,
            headline: if row.suspended {
                format!("위협 탐지 및 즉시 동결 — {} (PID {})", row.image, row.pid)
            } else {
                format!(
                    "위협 탐지 — 동결 실패, 네트워크 차단 — {} (PID {})",
                    row.image, row.pid
                )
            },
            detail: format!(
                "점수 {}{} · 상세 사건 기록(incident.json)을 읽지 못했습니다",
                row.score,
                row.dump_path
                    .as_deref()
                    .map(|_| " · 메모리 덤프 저장됨")
                    .unwrap_or("")
            ),
            badge: if row.suspended {
                Badge::new("동결됨", Tone::Bad)
            } else {
                Badge::new("네트워크 차단", Tone::Warn)
            },
            note: None,
        },
    }
}

/// The response timeline: measured steps from `incident.json`, or the snapshot's bare facts.
fn timeline_for(row: Option<&IncidentRow>, incident: Option<&IncidentSummary>) -> Vec<TimelineRow> {
    let Some(row) = row else {
        return Vec::new();
    };
    match incident.filter(|incident| incident.pid == row.pid) {
        Some(incident) => {
            let mut rows = vec![TimelineRow {
                at: "+0ms".to_string(),
                text: format!("신호 감지 — {}", incident.signal_summary()),
                value: format!("점수 +{}", incident.score),
                tone: Tone::Bad,
            }];
            for step in &incident.steps {
                rows.push(TimelineRow {
                    at: String::new(),
                    text: step.label.clone(),
                    value: if step.value.is_empty() {
                        if step.ok {
                            "완료".to_string()
                        } else {
                            "실패".to_string()
                        }
                    } else {
                        step.value.clone()
                    },
                    tone: if step.ok { Tone::Good } else { Tone::Bad },
                });
            }
            if let Some(key_scan) = incident.key_candidates {
                rows.push(TimelineRow {
                    at: String::new(),
                    text: "후보 키 스캔 → 복구 준비".to_string(),
                    value: format!("키 {key_scan}건"),
                    tone: if key_scan > 0 {
                        Tone::Accent
                    } else {
                        Tone::Warn
                    },
                });
            }
            rows.push(TimelineRow {
                at: format!("+{}ms", incident.latency_ms),
                text: "대응 완료".to_string(),
                value: format!("전체 {}ms", incident.latency_ms),
                tone: Tone::Good,
            });
            rows
        }
        None => vec![
            TimelineRow {
                at: "+0ms".to_string(),
                text: "카나리·스코어러가 위협으로 판정".to_string(),
                value: format!("점수 +{}", row.score),
                tone: Tone::Bad,
            },
            TimelineRow {
                at: String::new(),
                text: "프로세스 트리 동결 (NtSuspendProcess)".to_string(),
                value: format!("PID {}", row.pid),
                tone: Tone::Good,
            },
        ],
    }
}

/// The 2×2 cards.
fn cards_for(state: &TrayState, doctor: Option<&DoctorView>) -> Vec<StatusCard> {
    let check = |id: &str| doctor.and_then(|view| view.checks.iter().find(|c| c.id == id));

    let kernel = match check("kernel-port") {
        Some(check) => StatusCard {
            id: "kernel-filter",
            title: "커널 미니필터 (blackwall_flt)".to_string(),
            detail: check.detail.clone(),
            badge: match check.status.as_str() {
                "PASS" => Badge::new("PASS", Tone::Good),
                "FAIL" => Badge::new("FAIL", Tone::Bad),
                _ => Badge::new("폴백 준비", Tone::Warn),
            },
        },
        None => StatusCard {
            id: "kernel-filter",
            title: "커널 미니필터 (blackwall_flt)".to_string(),
            detail: "자가진단을 실행하면 드라이버 연결 상태를 확인합니다.".to_string(),
            badge: Badge::new("확인 필요", Tone::Neutral),
        },
    };

    let etw = match (check("etw"), check("data-dir")) {
        (Some(etw), data) => StatusCard {
            id: "etw-decoy",
            title: "ETW & 디코이 워치독".to_string(),
            detail: match data {
                Some(data) if data.status != "PASS" => {
                    format!("{} · {}", etw.detail, data.detail)
                }
                Some(_) => format!("{} · 디코이 무결성 정상", etw.detail),
                None => etw.detail.clone(),
            },
            badge: merge_badges(&[
                etw.status.as_str(),
                data.map(|check| check.status.as_str()).unwrap_or("PASS"),
            ]),
        },
        _ => StatusCard {
            id: "etw-decoy",
            title: "ETW & 디코이 워치독".to_string(),
            detail: "자가진단을 실행하면 ETW 세션과 디코이 감시 상태를 확인합니다.".to_string(),
            badge: Badge::new("확인 필요", Tone::Neutral),
        },
    };

    let intel = match check("intel-db") {
        Some(check) => StatusCard {
            id: "intel-tls",
            title: "위협 인텔리전스 & TLS".to_string(),
            detail: check.detail.clone(),
            badge: match check.status.as_str() {
                "PASS" => Badge::new("정상", Tone::Good),
                "FAIL" => Badge::new("FAIL", Tone::Bad),
                _ => Badge::new("WARN", Tone::Warn),
            },
        },
        None => StatusCard {
            id: "intel-tls",
            title: "위협 인텔리전스 & TLS".to_string(),
            detail: "자가진단을 실행하면 IOC DB와 TLS 전송 상태를 확인합니다.".to_string(),
            badge: Badge::new("확인 필요", Tone::Neutral),
        },
    };

    let frozen = state.frozen_count();
    let network = if !state.connected {
        StatusCard {
            id: "host-network",
            title: "호스트 네트워크 상태".to_string(),
            detail: "서비스에 연결되지 않아 네트워크 상태를 읽을 수 없습니다. 인터넷이 막혀 있다면 관리자 명령 창에서 `blackwall-svc --unisolate` 실행.".to_string(),
            badge: Badge::new("확인 불가", Tone::Warn),
        }
    } else if state.host_isolated() {
        StatusCard {
            id: "host-network",
            title: "호스트 네트워크 상태".to_string(),
            detail: "호스트 전체 격리 — 루프백·DHCP만 허용".to_string(),
            badge: Badge::new("격리 중", Tone::Warn),
        }
    } else if frozen > 0 {
        StatusCard {
            id: "host-network",
            title: "호스트 네트워크 상태".to_string(),
            detail: format!("대상 프로세스 {frozen}건 아웃바운드 차단 중"),
            badge: Badge::new("격리 대기", Tone::Warn),
        }
    } else {
        StatusCard {
            id: "host-network",
            title: "호스트 네트워크 상태".to_string(),
            detail: "대상 프로세스 없음 · 아웃바운드 허용".to_string(),
            badge: Badge::new("정상", Tone::Good),
        }
    };

    vec![kernel, etw, intel, network]
}

/// The worst of several statuses, as one pill.
fn merge_badges(items: &[&str]) -> Badge {
    let worst = items
        .iter()
        .copied()
        .max_by_key(|status| match *status {
            "FAIL" => 2,
            "WARN" => 1,
            _ => 0,
        })
        .unwrap_or("PASS");
    match worst {
        "FAIL" => Badge::new("FAIL", Tone::Bad),
        "WARN" => Badge::new("WARN", Tone::Warn),
        _ => Badge::new("정상", Tone::Good),
    }
}

/// Draws tab 1 (Windows only; the model above holds every rule). `update_anim` is the
/// update pill's per-frame animation state; the return value is `true` when that pill was
/// clicked this frame.
#[cfg(windows)]
pub fn draw(
    ui: &mut eframe::egui::Ui,
    view: &DashboardView,
    update_anim: &mut super::update::UpdateAnim,
) -> bool {
    use eframe::egui::{self, Margin, RichText, Stroke};

    use crate::dashboard::{mix, rgb, theme, Tone};

    if let Some(banner) = &view.banner {
        egui::Frame::none()
            .fill(mix(theme::PANEL, theme::BAD, 0.22))
            .stroke(Stroke::new(1.0_f32, rgb(theme::BAD)))
            .rounding(8.0)
            .inner_margin(Margin::same(12.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(&banner.headline)
                                .size(13.5)
                                .color(rgb(theme::TEXT)),
                        );
                        ui.label(
                            RichText::new(&banner.detail)
                                .size(11.5)
                                .color(rgb(theme::MUTED)),
                        );
                        if let Some(note) = &banner.note {
                            ui.label(RichText::new(note).size(11.0).color(rgb(theme::WARN)));
                        }
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        super::badge(ui, &banner.badge);
                    });
                });
            });
        ui.add_space(10.0);
    }

    for pair in view.cards.chunks(2) {
        ui.columns(2, |columns| {
            for (index, card) in pair.iter().enumerate() {
                let ui = &mut columns[index];
                egui::Frame::none()
                    .fill(rgb(theme::CARD))
                    .stroke(Stroke::new(
                        1.0_f32,
                        mix(theme::LINE, theme::ACCENT_DEEP, 0.35),
                    ))
                    .rounding(5.0)
                    .inner_margin(Margin::same(12.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(&card.title)
                                    .size(12.5)
                                    .color(rgb(theme::TEXT)),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| super::badge(ui, &card.badge),
                            );
                        });
                        ui.label(
                            RichText::new(&card.detail)
                                .size(11.0)
                                .color(rgb(theme::MUTED)),
                        );
                    });
            }
        });
        ui.add_space(8.0);
    }

    ui.add_space(2.0);
    // The one-click program update: springy pill button with its caption underneath.
    let update_clicked = super::update::draw(ui, &view.update, update_anim);
    ui.add_space(2.0);
    egui::Frame::none()
        .fill(rgb(theme::PANEL))
        .stroke(Stroke::new(
            1.0_f32,
            mix(theme::LINE, theme::ACCENT_DEEP, 0.45),
        ))
        .rounding(6.0)
        .inner_margin(Margin::same(12.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(if view.incidents.is_empty() {
                    "최근 탐지 사건 및 대응 타임라인".to_string()
                } else {
                    format!(
                        "최근 탐지 사건 및 대응 타임라인 — {} (PID {})",
                        view.incidents[0].image, view.incidents[0].pid
                    )
                })
                .size(12.5)
                .color(rgb(theme::TEXT)),
            );
            ui.add_space(6.0);
            if view.incidents.is_empty() {
                ui.label(
                    RichText::new("동결된 프로세스가 없습니다. 보호는 정상 가동 중입니다.")
                        .size(11.5)
                        .color(rgb(theme::MUTED)),
                );
            }
            if let Some(quarantine) = view.newest_quarantine() {
                ui.label(
                    RichText::new(format!("사건 폴더: {quarantine}"))
                        .size(11.0)
                        .color(rgb(theme::MUTED)),
                );
            }
            for row in &view.timeline {
                egui::Frame::none()
                    .fill(rgb(theme::BG))
                    .rounding(4.0)
                    .inner_margin(Margin::symmetric(8.0, 5.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(if row.at.is_empty() {
                                    "·".to_string()
                                } else {
                                    row.at.clone()
                                })
                                .monospace()
                                .size(11.0)
                                .color(rgb(theme::MUTED)),
                            );
                            ui.label(RichText::new(&row.text).size(12.0).color(rgb(theme::TEXT)));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new(&row.value)
                                            .size(11.5)
                                            .color(rgb(row.tone.rgb())),
                                    );
                                },
                            );
                        });
                    });
                ui.add_space(4.0);
            }
            let footer = format!(
                "{} · 가동 {} · 서비스 {}",
                view.status_rows
                    .iter()
                    .find(|row| row.label == "감시 폴더")
                    .map(|row| format!("감시 폴더 {}", row.value))
                    .unwrap_or_else(|| "감시 폴더 없음".to_string()),
                view.status_rows
                    .iter()
                    .find(|row| row.label == "가동 시간")
                    .map(|row| row.value.clone())
                    .unwrap_or_default(),
                view.status_rows
                    .iter()
                    .find(|row| row.label == "서비스 버전")
                    .map(|row| row.value.clone())
                    .unwrap_or_default()
            );
            ui.add_space(4.0);
            ui.label(RichText::new(footer).size(10.5).color(rgb(theme::MUTED)));
            if let Some(error) = &view.error {
                ui.label(RichText::new(error).size(11.0).color(rgb(Tone::Warn.rgb())));
            }
        });
    update_clicked
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dashboard::action_for;
    use blackwall_core::ipc::{FrozenProcess, PROTOCOL_VERSION};

    /// Tab 1 with nothing but the snapshot: what `--print-dashboard` does when the other
    /// tabs have not run yet.
    fn build_view(state: &TrayState) -> DashboardView {
        build_view_with(state, &DashboardInputs::default())
    }

    fn status(frozen: Vec<FrozenProcess>, host_isolated: bool) -> StatusSnapshot {
        let active_alerts = frozen.len() as u32;
        StatusSnapshot {
            protocol_version: PROTOCOL_VERSION,
            service_version: "0.1.0".to_string(),
            protected: true,
            host_isolated,
            uptime_secs: 3_725,
            frozen_processes: frozen,
            active_alerts,
            watched_directories: vec![r"C:\Users\me\Documents".to_string()],
            captured_at_ms: 1_000,
            frozen_truncated: 0,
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
                r"C:\ProgramData\BlackWall\Quarantine\inc_{frozen_at_ms}_{pid}\fast_rw_dump.bin"
            )),
            quarantine_dir: None,
            suspended: true,
        }
    }

    fn connected(snapshot: StatusSnapshot) -> TrayState {
        let mut state = TrayState::disconnected("not queried");
        state.apply_status(snapshot);
        state
    }

    #[test]
    fn a_service_that_does_not_report_protection_is_not_shown_as_protected() {
        let mut snapshot = status(Vec::new(), false);
        snapshot.protected = false;
        let view = build_view(&connected(snapshot));
        assert!(view.status_rows[0].value.starts_with("보호 확인 안 됨"));
        assert_eq!(view.status_rows[0].tone, Tone::Warn);
    }

    #[test]
    fn a_healthy_service_shows_protection_and_no_incidents() {
        let view = build_view(&connected(status(Vec::new(), false)));
        assert!(view.incidents.is_empty());
        assert!(view.banner.is_none());
        assert!(view.timeline.is_empty());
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
        assert!(text.contains("banner none"), "{text}");
        assert!(
            text.contains("button id=dashboard:resume:0 enabled=false"),
            "{text}"
        );
        assert!(
            text.contains("button id=dashboard:host_toggle enabled=true"),
            "{text}"
        );
        assert!(
            text.contains("tab id=overview active=true label=보호 상태 · 위협 대응"),
            "{text}"
        );
        assert!(text.contains("tab id=recover active=false"), "{text}");
        assert!(text.contains("tab id=doctor active=false"), "{text}");
    }

    #[test]
    fn the_update_button_is_printed_with_the_state_from_app_update_json() {
        use blackwall_core::upgrade::{AppUpdatePhase, AppUpdatePolicy, AppUpdateState};

        // With no app_update.json the button invites a check, in the crimson accent.
        let idle = build_view(&connected(status(Vec::new(), false)));
        let text = idle.render_text();
        assert!(
            text.contains(
                "update id=dashboard:update state=idle tone=accent enabled=true label=업데이트 확인"
            ),
            "{text}"
        );
        assert!(text.contains("detail=현재 v0.1.0"), "{text}");

        // An app_update.json saying up to date turns the button green with its caption.
        let mut state = connected(status(Vec::new(), false));
        state.app_update = Some(AppUpdateState {
            phase: AppUpdatePhase::UpToDate,
            ..AppUpdateState::idle(AppUpdatePolicy::Notify, "1.1.0", 1)
        });
        let view = build_view(&state);
        let text = view.render_text();
        assert!(
            text.contains(
                "update id=dashboard:update state=up_to_date tone=good enabled=true label=최신 버전 detail=v1.1.0 사용 중 · 최신 버전입니다"
            ),
            "{text}"
        );
        assert_eq!(view.update.tone, Tone::Good);
        assert_eq!(view.update.kind, update::UpdateKind::UpToDate);

        // A parked release is offered for install.
        let mut state = connected(status(Vec::new(), false));
        let mut available = AppUpdateState::idle(AppUpdatePolicy::Notify, "1.1.0", 1);
        available.phase = AppUpdatePhase::Available;
        available.available = Some(blackwall_core::upgrade::AvailableRelease {
            version: "1.2.0".to_string(),
            driver_changed: false,
            msi_size: 1024,
            published_at: 1,
            notes: None,
        });
        state.app_update = Some(available);
        let view = build_view(&state);
        assert_eq!(view.update.state.wire_name(), "available");
        assert!(
            view.update.label.contains("v1.2.0"),
            "{}",
            view.update.label
        );
        assert!(view.update.enabled, "one click installs it");
    }

    #[test]
    fn a_reply_that_left_records_out_says_so_on_the_card() {
        // Hardening wave 18: the service trims a reply over the frame budget and counts what
        // it left out; the card must not present the shorter list as the whole incident.
        let mut snapshot = status(vec![frozen(4242, 120, 900), frozen(5151, 100, 950)], false);
        snapshot.frozen_truncated = 10;
        let view = build_view(&connected(snapshot));
        assert_eq!(view.status_rows[1].value, "2건 (일부 생략 10건)");
        assert_eq!(view.status_rows[1].tone, Tone::Bad);
        assert!(
            view.render_text().contains("일부 생략 10건"),
            "{}",
            view.render_text()
        );

        // Without truncation the card is what it always was.
        let plain = build_view(&connected(status(vec![frozen(4242, 120, 900)], false)));
        assert_eq!(plain.status_rows[1].value, "1건");
    }

    #[test]
    fn the_four_cards_are_always_present_and_say_what_is_unknown() {
        let view = build_view(&connected(status(Vec::new(), false)));
        let ids: Vec<&str> = view.cards.iter().map(|card| card.id).collect();
        assert_eq!(
            ids,
            vec!["kernel-filter", "etw-decoy", "intel-tls", "host-network"]
        );
        for card in &view.cards[..3] {
            assert_eq!(card.badge.text, "확인 필요", "{}", card.id);
            assert_eq!(card.badge.tone, Tone::Neutral);
        }
        assert_eq!(view.cards[3].badge.text, "정상");
        assert_eq!(view.cards[3].badge.tone, Tone::Good);
    }

    #[test]
    fn doctor_facts_reach_the_cards() {
        let doctor = DoctorView::from_document(
            &serde_json::json!({
                "overall": "WARN", "passed": 5, "warned": 2, "failed": 0,
                "checks": [
                    {"id": "kernel-port", "title": "커널", "status": "WARN", "detail": "드라이버 미로드"},
                    {"id": "etw", "title": "ETW", "status": "PASS", "detail": "승격"},
                    {"id": "intel-db", "title": "인텔", "status": "PASS", "detail": "quick_check ok"},
                    {"id": "data-dir", "title": "데이터", "status": "PASS", "detail": "쓰기 가능"}
                ]
            }),
            String::new(),
        );
        let view = build_view_with(
            &connected(status(Vec::new(), true)),
            &DashboardInputs {
                doctor: Some(&doctor),
                ..DashboardInputs::default()
            },
        );
        assert_eq!(view.cards[0].badge.text, "폴백 준비");
        assert_eq!(view.cards[0].badge.tone, Tone::Warn);
        assert_eq!(view.cards[0].detail, "드라이버 미로드");
        assert_eq!(view.cards[1].badge.text, "정상");
        assert!(view.cards[1].detail.contains("디코이 무결성 정상"));
        assert_eq!(view.cards[2].badge.text, "정상");
        assert_eq!(view.cards[3].badge.text, "격리 중");
    }

    #[test]
    fn a_decoy_warning_makes_the_watchdog_card_warn() {
        let doctor = DoctorView::from_document(
            &serde_json::json!({
                "overall": "WARN", "checks": [
                    {"id": "etw", "title": "ETW", "status": "PASS", "detail": "승격"},
                    {"id": "data-dir", "title": "데이터", "status": "WARN", "detail": "데코이 변조 흔적"}
                ]
            }),
            String::new(),
        );
        let view = build_view_with(
            &connected(status(Vec::new(), false)),
            &DashboardInputs {
                doctor: Some(&doctor),
                ..DashboardInputs::default()
            },
        );
        assert_eq!(view.cards[1].badge.text, "WARN");
        assert!(view.cards[1].detail.contains("데코이 변조 흔적"));
    }

    #[test]
    fn a_frozen_process_fills_the_banner_the_timeline_and_the_buttons() {
        let view = build_view(&connected(status(vec![frozen(4242, 100, 1_500)], false)));
        assert_eq!(view.incidents.len(), 1);
        assert_eq!(view.incidents[0].pid, 4242);
        assert_eq!(view.incidents[0].image, "sim_4242.exe");
        assert_eq!(view.status_rows[0].tone, Tone::Bad);
        assert!(view.status_rows[0].value.contains("1건"));

        let banner = view.banner.as_ref().expect("banner");
        assert_eq!(banner.pid, 4242);
        assert_eq!(banner.badge.text, "동결됨");
        assert!(banner.headline.contains("sim_4242.exe"));
        assert!(banner.detail.contains("점수 100"));

        // The snapshot alone still yields a two-row timeline (nothing is invented).
        assert_eq!(view.timeline.len(), 2);
        assert!(view.timeline[0].text.contains("위협으로 판정"));
        assert_eq!(view.timeline[1].value, "PID 4242");

        let text = view.render_text();
        assert!(
            text.contains("incident pid=4242 score=100 image=sim_4242.exe frozen_at_ms=1500"),
            "{text}"
        );
        assert!(text.contains("banner pid=4242"), "{text}");
        assert!(
            text.contains("button id=dashboard:resume:4242 enabled=true"),
            "{text}"
        );
        assert!(
            text.contains("button id=dashboard:terminate:4242 enabled=true"),
            "{text}"
        );
        assert!(
            text.contains("button id=dashboard:recover:4242 enabled=true"),
            "{text}"
        );

        let resume = action_for("dashboard:resume:4242", &view.buttons).expect("resume");
        assert_eq!(resume, DashboardAction::Resume { pid: 4242 });
        let Some(blackwall_core::ipc::UserAction::FalsePositiveResume {
            pid,
            add_to_whitelist,
            ..
        }) = resume.to_user_action()
        else {
            panic!("resume must map to FalsePositiveResume");
        };
        assert_eq!(pid, 4242);
        assert!(add_to_whitelist);
    }

    #[test]
    fn the_recovery_button_carries_the_incident_folder() {
        let view = build_view(&connected(status(vec![frozen(4242, 100, 1_500)], false)));
        let action = action_for("dashboard:recover:4242", &view.buttons).expect("recover");
        assert!(action.to_user_action().is_none(), "no IPC for a tab switch");
        match action {
            DashboardAction::OpenRecover { incident } => {
                let dir = incident.expect("quarantine folder");
                assert!(
                    dir.replace('\\', "/").ends_with("Quarantine/inc_1500_4242"),
                    "{dir}"
                );
            }
            other => panic!("unexpected action {other:?}"),
        }
    }

    #[test]
    fn incident_json_turns_the_timeline_into_measured_steps() {
        let incident = incident::parse(
            r#"{
                "schema_version": 1, "pid": 4242, "image_path": "C:\\x\\sim_4242.exe",
                "score": 125, "severity": "critical", "frozen": true, "latency_ms": 33,
                "detected_at_ms": 1000, "generated_at_ms": 1500,
                "signals": [{"code": "canary_modify", "weight": 100, "occurrences": 2}],
                "dump": {"path": "C:\\q\\fast_rw_dump.bin", "bytes_written": 1468006, "regions": 9},
                "key_scan": {"candidate_count": 1},
                "response_steps": ["tree:[4242]", "suspend:4242:ok", "isolate:4242:ok", "dump:4242:1468006:C:\\q\\x.bin"]
            }"#,
        )
        .expect("parse");

        let view = build_view_with(
            &connected(status(vec![frozen(4242, 125, 1_500)], false)),
            &DashboardInputs {
                incident: Some(&incident),
                ..DashboardInputs::default()
            },
        );

        let banner = view.banner.as_ref().expect("banner");
        assert!(banner.headline.contains("즉시 동결 완료"));
        assert!(
            banner.detail.contains("카나리 변조 시도 ×2"),
            "{}",
            banner.detail
        );
        assert!(banner.detail.contains("덤프 1.4 MB"), "{}", banner.detail);
        assert!(banner.detail.contains("추출 키 1건"), "{}", banner.detail);

        // signal → 4 steps → key scan → completion
        assert_eq!(view.timeline.len(), 7);
        assert_eq!(view.timeline[0].value, "점수 +125");
        assert_eq!(
            view.timeline[1].text,
            "프로세스 트리 탐색 (NtQuerySystemInformation)"
        );
        assert_eq!(view.timeline[4].text, "메모리 덤프 (MiniDumpWriteDump)");
        assert_eq!(view.timeline[5].value, "키 1건");
        assert_eq!(view.timeline[6].at, "+33ms");

        let text = view.render_text();
        assert!(text.contains("timeline step=1 at=+0ms"), "{text}");
        assert!(text.contains("timeline step=7 at=+33ms"), "{text}");
    }

    #[test]
    fn an_allowlist_mismatch_is_explained_in_the_banner_and_the_timeline() {
        // The user allowed `agent.exe`; the binary at that path changed, so it was frozen.
        // The banner has to say that, in those words, or the freeze looks like a false
        // positive on a program the user themselves cleared (hardening wave 7).
        let incident = incident::parse(
            r#"{
                "schema_version": 1, "pid": 4242, "image_path": "C:\\x\\sim_4242.exe",
                "score": 100, "severity": "critical", "frozen": true, "latency_ms": 12,
                "detected_at_ms": 1000, "generated_at_ms": 1500,
                "signals": [{"code": "canary_modify", "weight": 100, "occurrences": 1}],
                "allowlist": {
                    "status": "hash_mismatch",
                    "image_path": "C:\\Apps\\agent.exe",
                    "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "actual_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "note": "허용 목록 경로에서 바이너리 해시가 변경되어 차단됨"
                },
                "response_steps": ["tree:[4242]", "suspend:4242:ok"]
            }"#,
        )
        .expect("parse");

        let view = build_view_with(
            &connected(status(vec![frozen(4242, 100, 1_500)], false)),
            &DashboardInputs {
                incident: Some(&incident),
                ..DashboardInputs::default()
            },
        );

        let banner = view.banner.as_ref().expect("banner");
        let note = banner.note.as_deref().expect("the reason is on the banner");
        assert!(
            note.contains("허용 목록 경로에서 바이너리 해시가 변경되어 차단됨"),
            "{note}"
        );
        assert!(note.contains("--allowlist-remove"), "{note}");
        assert!(
            note.contains("aaaaaaaaaaaa…") && note.contains("bbbbbbbbbbbb…"),
            "the two digests are on screen: {note}"
        );

        // signal → allowlist reason → 2 response steps → completion
        assert_eq!(view.timeline.len(), 5, "{:#?}", view.timeline);
        assert_eq!(
            view.timeline[1].text,
            "허용 목록 경로에서 바이너리 해시가 변경되어 차단됨"
        );
        assert_eq!(view.timeline[1].tone, Tone::Bad);

        let text = view.render_text();
        assert!(
            text.contains("banner_note=…") || text.contains(" note="),
            "{text}"
        );
        assert!(
            text.contains("허용 목록 경로에서 바이너리 해시가 변경되어"),
            "{text}"
        );
    }

    #[test]
    fn a_signed_versioned_change_leads_with_the_update_branch() {
        // Chrome changed its `chrome.exe` inside `…\Application\120.0.6099.109\`. The banner
        // must say "this may be an update" *first*, name the evidence, and still send the
        // user to the button — never resume anything on its own (wave 9).
        let incident = incident::parse(
            r#"{
                "schema_version": 1, "pid": 4242, "image_path": "C:\\x\\sim_4242.exe",
                "score": 100, "severity": "critical", "frozen": true, "latency_ms": 12,
                "detected_at_ms": 1000, "generated_at_ms": 1500,
                "signals": [{"code": "canary_modify", "weight": 100, "occurrences": 1}],
                "allowlist": {
                    "status": "hash_mismatch",
                    "image_path": "C:\\Users\\me\\AppData\\Local\\Google\\Chrome\\Application\\120.0.6099.109\\chrome.exe",
                    "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "actual_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "note": "허용 목록 경로의 바이너리가 바뀌어 차단했습니다 — 정상 업데이트일 수 있습니다.",
                    "approved_at_ms": 1730000000000,
                    "approval_age_days": 3,
                    "signature": "signed",
                    "version_folder": "120.0.6099.109",
                    "likely_update": true,
                    "evidence": ["현재 파일: 서명 있음 (Authenticode 유효)"],
                    "if_update": ["정품이라면 트레이의 [오탐: 재개]로 새 파일을 승인하십시오."],
                    "if_not_update": ["재개하지 마십시오."]
                },
                "response_steps": ["suspend:4242:ok"]
            }"#,
        )
        .expect("parse");
        let view = build_view_with(
            &connected(status(vec![frozen(4242, 100, 1_500)], false)),
            &DashboardInputs {
                incident: Some(&incident),
                ..DashboardInputs::default()
            },
        );
        let note = view
            .banner
            .as_ref()
            .expect("banner")
            .note
            .as_deref()
            .expect("note");
        assert!(
            note.contains("서명된 프로그램이 버전 폴더에서 교체되었습니다"),
            "{note}"
        );
        assert!(note.contains("[오탐: 재개]"), "{note}");
        assert!(
            note.contains("서명 유효")
                && note.contains("120.0.6099.109")
                && note.contains("승인 3일 전"),
            "the evidence is on screen: {note}"
        );
        assert!(note.contains("--allowlist-remove"), "{note}");
    }

    #[test]
    fn an_unsigned_change_never_leads_with_the_update_branch() {
        let incident = incident::parse(
            r#"{
                "schema_version": 1, "pid": 4242, "image_path": "C:\\x\\sim_4242.exe",
                "score": 100, "severity": "critical", "frozen": true, "latency_ms": 12,
                "detected_at_ms": 1000, "generated_at_ms": 1500,
                "signals": [{"code": "canary_modify", "weight": 100, "occurrences": 1}],
                "allowlist": {
                    "status": "hash_mismatch",
                    "image_path": "C:\\Apps\\Backup\\agent.exe",
                    "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "actual_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "note": "허용 목록 경로의 바이너리가 바뀌어 차단했습니다.",
                    "signature": "unsigned",
                    "likely_update": false
                },
                "response_steps": ["suspend:4242:ok"]
            }"#,
        )
        .expect("parse");
        let view = build_view_with(
            &connected(status(vec![frozen(4242, 100, 1_500)], false)),
            &DashboardInputs {
                incident: Some(&incident),
                ..DashboardInputs::default()
            },
        );
        let note = view
            .banner
            .as_ref()
            .expect("banner")
            .note
            .clone()
            .expect("note");
        assert!(note.contains("교체일 수도 있습니다"), "{note}");
        assert!(note.contains("재개하지 말고 지원 번들을 보관"), "{note}");
        assert!(note.contains("서명 없음"), "{note}");
        assert!(
            !note.contains("서명된 프로그램"),
            "an unsigned file is not described as a signed update: {note}"
        );
    }

    #[test]
    fn the_banner_says_why_the_score_justified_the_freeze() {
        let incident = incident::parse(
            r#"{
                "schema_version": 1, "pid": 4242, "image_path": "C:\\x\\sim_4242.exe",
                "score": 100, "severity": "critical", "frozen": true, "latency_ms": 12,
                "detected_at_ms": 1000, "generated_at_ms": 1012,
                "signals": [{"code": "canary_modify", "weight": 100, "occurrences": 1}],
                "score_breakdown": {"total": 100, "note": "점수 100 (임계값 100) — 카나리(미끼 문서) 변조 +100 · 인증서 없음 · 제외 목록(OS/백신/동기화/자기 자신) 해당 없음"},
                "response_steps": ["suspend:4242:ok"]
            }"#,
        )
        .expect("parse");
        let view = build_view_with(
            &connected(status(vec![frozen(4242, 100, 1_500)], false)),
            &DashboardInputs {
                incident: Some(&incident),
                ..DashboardInputs::default()
            },
        );
        let note = view
            .banner
            .as_ref()
            .expect("banner")
            .note
            .as_deref()
            .expect("the reason is on the banner");
        assert!(note.contains("점수 100"), "{note}");
        assert!(note.contains("카나리(미끼 문서) 변조"), "{note}");
        assert!(
            view.render_text().contains("note=점수 100"),
            "{}",
            view.render_text()
        );
    }

    #[test]
    fn an_ordinary_incident_has_no_banner_note() {
        let incident = incident::parse(
            r#"{"schema_version":1,"pid":4242,"frozen":true,"response_steps":["suspend:4242:ok"]}"#,
        )
        .expect("parse");
        let view = build_view_with(
            &connected(status(vec![frozen(4242, 100, 1_500)], false)),
            &DashboardInputs {
                incident: Some(&incident),
                ..DashboardInputs::default()
            },
        );
        assert_eq!(view.banner.as_ref().expect("banner").note, None);
        // The allowlist button keeps its place in the action bar (the smoke dump asserts the
        // id) but an ordinary freeze offers no allowlist action: it must be disabled, because
        // there is no path to remove and a button that cannot say what it removes is a lie.
        let text = view.render_text();
        assert!(
            !text.contains("enabled=true label=허용 목록에서 제거"),
            "an ordinary incident offers no allowlist action: {text}"
        );
    }

    #[test]
    fn an_incident_of_another_pid_is_not_used_for_this_banner() {
        let incident =
            incident::parse(r#"{"schema_version":1,"pid":999,"frozen":true,"response_steps":[]}"#)
                .expect("parse");
        let view = build_view_with(
            &connected(status(vec![frozen(4242, 100, 1_500)], false)),
            &DashboardInputs {
                incident: Some(&incident),
                ..DashboardInputs::default()
            },
        );
        assert_eq!(view.timeline.len(), 2, "falls back to the snapshot rows");
        assert_eq!(view.banner.as_ref().expect("banner").badge.text, "동결됨");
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
        assert_eq!(
            view.banner.as_ref().expect("banner").pid,
            2,
            "the banner is the newest freeze"
        );
    }

    #[test]
    fn host_isolation_is_reflected_in_the_row_and_the_toggle() {
        let view = build_view(&connected(status(Vec::new(), true)));
        assert_eq!(view.status_rows[2].value, "켜짐 (루프백·DHCP만 허용)");
        assert_eq!(view.status_rows[2].tone, Tone::Warn);
        let toggle = action_for("dashboard:host_toggle", &view.buttons).expect("toggle");
        assert_eq!(toggle, DashboardAction::SetHostIsolation { isolate: false });
        assert!(matches!(
            toggle.to_user_action(),
            Some(blackwall_core::ipc::UserAction::HostUnisolate)
        ));
        assert_eq!(view.cards[3].badge.text, "격리 중");
    }

    #[test]
    fn a_disconnected_service_disables_every_action_but_the_tools_and_close() {
        let mut state = TrayState::disconnected("pipe unavailable");
        state.apply_error("pipe unavailable");
        let view = build_view(&state);
        assert!(!view.buttons[0].enabled, "resume needs the service");
        assert!(!view.buttons[1].enabled, "terminate needs the service");
        assert!(
            !view.buttons[2].enabled,
            "removing an allowlist decision needs the service (and an incident that says which path)"
        );
        assert!(!view.buttons[3].enabled, "host isolation needs the service");
        assert!(
            view.buttons[4].enabled,
            "the recovery wizard works without a live service"
        );
        assert!(view.buttons[5].enabled, "close is always possible");
        assert_eq!(view.status_rows[0].tone, Tone::Warn);
        assert_eq!(view.cards[3].badge.text, "확인 불가");
        assert!(view.render_text().contains("error=pipe unavailable"));
    }

    #[test]
    fn the_allowlist_button_is_offered_only_for_a_hash_mismatch_incident() {
        // Hardening wave 14: the second branch of the mismatch banner ("do not resume this") is
        // now a button. It must carry the path the incident recorded — and it must be absent
        // (disabled and empty) when the newest incident is an ordinary freeze, or the user
        // would be pressing a button that cannot say what it removes.
        let incident = incident::parse(
            r#"{
                "schema_version": 1, "pid": 4242, "image_path": "C:\\x\\sim_4242.exe",
                "score": 100, "severity": "critical", "frozen": true, "latency_ms": 12,
                "detected_at_ms": 1000, "generated_at_ms": 1500,
                "signals": [{"code": "canary_modify", "weight": 100, "occurrences": 1}],
                "allowlist": {
                    "status": "hash_mismatch",
                    "image_path": "C:\\Apps\\agent.exe",
                    "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "actual_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "note": "허용 목록 경로에서 바이너리 해시가 변경되어 차단됨"
                },
                "response_steps": ["suspend:4242:ok"]
            }"#,
        )
        .expect("parse");
        let view = build_view_with(
            &connected(status(vec![frozen(4242, 100, 1_500)], false)),
            &DashboardInputs {
                incident: Some(&incident),
                ..DashboardInputs::default()
            },
        );

        let button = view
            .buttons
            .iter()
            .find(|button| button.id == "dashboard:allowlist-remove:4242")
            .expect("the mismatch offers a way to drop the stale approval");
        assert!(button.enabled);
        assert_eq!(button.label, "허용 목록에서 제거");
        assert_eq!(
            button.action,
            DashboardAction::RemoveFromAllowlist {
                image: r"C:\Apps\agent.exe".to_string()
            }
        );
        assert_eq!(
            action_for("dashboard:allowlist-remove:4242", &view.buttons),
            Some(DashboardAction::RemoveFromAllowlist {
                image: r"C:\Apps\agent.exe".to_string()
            })
        );

        // An ordinary freeze (no allowlist section) keeps the button, disabled and nameless.
        let plain = build_view_with(
            &connected(status(vec![frozen(4242, 100, 1_500)], false)),
            &DashboardInputs::default(),
        );
        let button = plain
            .buttons
            .iter()
            .find(|button| button.id == "dashboard:allowlist-remove:4242")
            .expect("the slot is stable; the smoke dump asserts the id");
        assert!(
            !button.enabled,
            "nothing to remove: the button does nothing"
        );
        assert_eq!(
            action_for("dashboard:allowlist-remove:4242", &plain.buttons),
            None
        );
    }

    #[test]
    fn a_frozen_process_without_a_dump_has_no_quarantine_folder() {
        let mut process = frozen(4242, 100, 1_500);
        process.dump_path = None;
        let view = build_view(&connected(status(vec![process], false)));
        assert!(view.incidents[0].quarantine_dir().is_none());
        let action = action_for("dashboard:recover:4242", &view.buttons).expect("recover");
        assert_eq!(action, DashboardAction::OpenRecover { incident: None });
        assert!(view
            .banner
            .as_ref()
            .expect("banner")
            .detail
            .contains("incident.json"));
    }

    #[test]
    fn the_recovery_run_is_visible_on_the_first_tab() {
        let mut recover = RecoverView::new().with_incident("C:\\q\\inc_1500_4242");
        recover.apply_document(
            &serde_json::json!({
                "schema_version": 1, "verified": 1, "probable": 0, "unmatched": 0,
                "written": 0, "files_scanned": 1, "files": [], "warnings": []
            }),
            String::new(),
            false,
        );
        let view = build_view_with(
            &connected(status(vec![frozen(4242, 100, 1_500)], false)),
            &DashboardInputs {
                recover: Some(&recover),
                ..DashboardInputs::default()
            },
        );
        assert_eq!(
            view.newest_quarantine()
                .unwrap_or_default()
                .replace('\\', "/"),
            "C:/ProgramData/BlackWall/Quarantine/inc_1500_4242"
        );
        let button = view
            .buttons
            .iter()
            .find(|button| button.id == "dashboard:recover:4242")
            .expect("recovery button");
        assert!(
            button.label.contains("(1건)"),
            "the first tab shows what the wizard found: {}",
            button.label
        );
    }

    #[test]
    fn an_isolate_only_response_enables_the_resume_button_and_says_it_was_not_frozen() {
        // Issue #35: `NtSuspendProcess` failed on the attack root while the WFP block landed on
        // the detected process. The old snapshot had `active_alerts: 1`, no records, and a
        // disabled `[오탐: 재개]` — the block could only be lifted by restarting the service.
        let mut isolated = frozen(22412, 100, 1_500);
        isolated.image_path = r"D:\Maple\NxOverlay\DwarfAxe.exe".to_string();
        isolated.dump_path = None;
        isolated.quarantine_dir =
            Some(r"C:\ProgramData\BlackWall\Quarantine\inc_1500_22412".to_string());
        isolated.suspended = false;

        let view = build_view(&connected(status(vec![isolated], false)));
        assert_eq!(view.incidents.len(), 1);
        assert_eq!(view.incidents[0].image, "DwarfAxe.exe");
        assert_eq!(
            view.incidents[0].quarantine_dir().as_deref(),
            Some(r"C:\ProgramData\BlackWall\Quarantine\inc_1500_22412")
        );
        assert!(view.status_rows[0].value.contains("동결 실패"));
        assert!(view.status_rows[1].value.contains("네트워크 차단"));

        let banner = view.banner.as_ref().expect("banner");
        assert_eq!(banner.badge.text, "네트워크 차단");
        assert!(
            banner.headline.contains("동결 실패, 네트워크 차단"),
            "{}",
            banner.headline
        );

        let text = view.render_text();
        assert!(
            text.contains("button id=dashboard:resume:22412 enabled=true label=격리 해제"),
            "{text}"
        );
        assert!(
            text.contains("button id=dashboard:terminate:22412 enabled=true"),
            "{text}"
        );
        let action = action_for("dashboard:resume:22412", &view.buttons).expect("resume");
        assert_eq!(action, DashboardAction::Resume { pid: 22412 });
        match action.to_user_action() {
            Some(blackwall_core::ipc::UserAction::FalsePositiveResume { pid, .. }) => {
                assert_eq!(pid, 22412, "the same action lifts the WFP block");
            }
            other => panic!("expected FalsePositiveResume, got {other:?}"),
        }
    }
}
