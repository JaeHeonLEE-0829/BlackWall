//! The "확인 필요" alert: what the toast shows, and what the dashboard's `!` explains.
//!
//! The tray writes the newest notification to `…\BlackWall\state\pending_alert.json` when it
//! raises a toast. The toast child and the dashboard read it from there, so neither needs the
//! text on its command line, and an alert the user dismissed from the toast is still waiting
//! behind the `!` until they read it.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::notify::{Notification, NotificationKind};

/// One alert the user has not acknowledged yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// `NotificationKind::name()`.
    pub kind: String,
    /// `Level::name()`.
    pub level: String,
    /// Bold line.
    pub title: String,
    /// Detail line (process name, PID, reason).
    pub body: String,
    /// Unix milliseconds when it was raised.
    pub at_ms: u64,
}

impl Alert {
    /// Builds the stored form of `note`.
    pub fn from_note(note: &Notification, at_ms: u64) -> Self {
        Self {
            kind: note.kind.name().to_string(),
            level: note.level.name().to_string(),
            title: note.title.clone(),
            body: note.body.clone(),
            at_ms,
        }
    }

    /// The notification kind, when it is one this build knows.
    pub fn kind(&self) -> Option<NotificationKind> {
        NotificationKind::ALL
            .into_iter()
            .find(|kind| kind.name() == self.kind)
    }

    /// The plain-language story behind the alert.
    pub fn story(&self) -> Story {
        story(self.kind())
    }
}

/// What happened, what BlackWall did, what the user should do — one sentence each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Story {
    /// Headline.
    pub headline: &'static str,
    /// 무슨 일이 있었나.
    pub what: &'static str,
    /// 블랙월이 한 일.
    pub done: &'static str,
    /// 사용자가 할 일.
    pub next: &'static str,
}

/// The story for `kind` (`None`: a kind from a newer build).
pub const fn story(kind: Option<NotificationKind>) -> Story {
    match kind {
        Some(NotificationKind::ThreatFrozen) => Story {
            headline: "랜섬웨어 의심 프로그램을 멈췄습니다",
            what: "어떤 프로그램이 짧은 시간에 많은 파일을 바꾸거나, 블랙월이 숨겨 둔 미끼 파일을 건드렸습니다.",
            done: "블랙월이 그 프로그램을 즉시 일시정지(동결)하고 네트워크를 막았습니다. 암호화 키가 남아 있도록 종료하지 않고 멈춰 두었으며, 파일 손상은 더 진행되지 않습니다.",
            next: "직접 실행한 믿을 수 있는 프로그램이면 [오탐: 재개], 모르는 프로그램이면 [프로세스 종료]를 누르세요. 아래 로그에 경고(노란색)와 오류(빨간색) 줄이 남아 있습니다.",
        },
        Some(NotificationKind::IsolationCleared) => Story {
            headline: "네트워크 격리가 풀렸습니다",
            what: "위협 대응 중 걸어 두었던 PC 전체 네트워크 차단이 해제되었습니다.",
            done: "블랙월이 방화벽 차단 규칙을 거두고 평소 보호 상태로 돌아갔습니다.",
            next: "직접 해제한 것이 아니라면 아래 로그에서 해제 시각과 이유를 확인하세요.",
        },
        Some(NotificationKind::ProtectionLost) => Story {
            headline: "보호가 꺼져 있습니다",
            what: "블랙월 서비스가 응답하지 않거나, 감시 기능 일부가 동작하지 않습니다.",
            done: "블랙월이 서비스 자동 재시작을 시도하고 있습니다.",
            next: "[자가진단] 탭에서 [다시 검사]와 [복구]를 눌러 보세요. 해결되지 않으면 아래 로그를 [전체 복사]해서 보내 주세요.",
        },
        Some(NotificationKind::DoctorFailed) => Story {
            headline: "자가진단에서 문제가 발견되었습니다",
            what: "블랙월 구성 요소 중 하나 이상이 검사를 통과하지 못했습니다.",
            done: "문제 항목을 [자가진단] 탭에 FAIL로 표시해 두었습니다.",
            next: "[복구]를 누르세요. 관리자 권한을 물으면 허용하면 됩니다. 계속 실패하면 아래 로그를 [전체 복사]해서 보내 주세요.",
        },
        Some(NotificationKind::AppUpdateAvailable) => Story {
            headline: "새 버전이 나왔습니다",
            what: "블랙월의 새 버전이 서명과 함께 게시되었습니다.",
            done: "서명과 해시를 확인했고, 설치는 아직 하지 않았습니다.",
            next: "트레이 메뉴에서 [업데이트 설치]를 누르세요.",
        },
        None => Story {
            headline: "확인이 필요한 일이 있습니다",
            what: "블랙월이 알림을 남겼습니다.",
            done: "자세한 내용은 아래 로그에 있습니다.",
            next: "아래 로그를 확인하고, 이해되지 않으면 [전체 복사]해서 보내 주세요.",
        },
    }
}

/// `…\BlackWall\state\pending_alert.json`.
pub fn path() -> PathBuf {
    crate::paths::state_dir().join("pending_alert.json")
}

/// Stores `alert` as the one pending alert (the newest wins).
pub fn save_to(path: &Path, alert: &Alert) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|err| err.to_string())?;
    }
    let bytes = serde_json::to_vec_pretty(alert).map_err(|err| err.to_string())?;
    std::fs::write(path, bytes).map_err(|err| err.to_string())
}

/// The pending alert, if any (a damaged file reads as none).
pub fn load_from(path: &Path) -> Option<Alert> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Acknowledges the pending alert.
pub fn clear_at(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Unix milliseconds now.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::Level;

    #[test]
    fn an_alert_round_trips_and_clears() {
        let dir = std::env::temp_dir().join(format!("bw_alert_test_{}", std::process::id()));
        let path = dir.join("pending_alert.json");
        let note = Notification::new(
            NotificationKind::ThreatFrozen,
            Level::Error,
            "위협 동결",
            "evil.exe (PID 4242)",
        );
        let alert = Alert::from_note(&note, 1_000);
        save_to(&path, &alert).expect("save");
        let loaded = load_from(&path).expect("load");
        assert_eq!(loaded, alert);
        assert_eq!(loaded.kind(), Some(NotificationKind::ThreatFrozen));
        assert_eq!(
            loaded.story().headline,
            "랜섬웨어 의심 프로그램을 멈췄습니다"
        );
        clear_at(&path);
        assert!(load_from(&path).is_none());
        std::fs::write(&path, b"{not json").expect("write");
        assert!(load_from(&path).is_none(), "a damaged file is no alert");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn every_kind_has_its_own_story() {
        let mut headlines: Vec<&str> = NotificationKind::ALL
            .into_iter()
            .map(|kind| story(Some(kind)).headline)
            .collect();
        headlines.push(story(None).headline);
        let count = headlines.len();
        headlines.sort_unstable();
        headlines.dedup();
        assert_eq!(headlines.len(), count);
    }
}
