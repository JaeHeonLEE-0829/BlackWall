//! Tray ↔ service reconnection tracking.
//!
//! The tray asks the service for a snapshot every two seconds, and every request opens a
//! fresh pipe connection (`\\.\pipe\BlackWallIPC` serves one request per client), so a
//! service restart is recovered from without any reconnect logic of its own: the next poll
//! simply connects to the new instance.
//!
//! What was missing is the part the *user* sees. Between the restart and the next successful
//! poll the tray showed "서비스 연결 끊김" with no indication that it came back, an outage was
//! invisible in the log, and the balloon center still remembered the frozen PIDs of the
//! previous session — so the first freeze after a restart could be silenced by a cooldown
//! that belonged to a process which no longer exists. [`ReconnectTracker`] is the pure state
//! machine behind all three: one observation per poll, one [`Transition`] when the answer
//! changes, and an outage length the tray can show and the smoke test can assert
//! (hardening wave 6, KH-085).

use std::fmt;
use std::time::{Duration, Instant};

/// How long the service must stay unreachable before the tray says so in a balloon.
///
/// Longer than any restart or update (one to three minutes on the owner's PC), so neither
/// ever fires it; short enough that a service which did not come back is not left to an
/// amber icon in the overflow area.
pub const OUTAGE_NOTICE_AFTER: Duration = Duration::from_secs(5 * 60);

/// What one poll changed about the tray/service connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transition {
    /// The connection state is what it was before.
    Unchanged,
    /// The first failed poll after a working service (or the very first poll).
    Lost {
        /// Why the poll failed (the transport's Korean sentence).
        detail: String,
    },
    /// A poll succeeded again after at least one failure.
    Restored {
        /// How long the service was unreachable, measured from the first failed poll.
        outage: Duration,
        /// How many polls failed during the outage.
        failed_polls: u32,
    },
}

impl Transition {
    /// `true` for [`Transition::Restored`].
    pub fn is_restored(&self) -> bool {
        matches!(self, Transition::Restored { .. })
    }

    /// `true` for [`Transition::Lost`].
    pub fn is_lost(&self) -> bool {
        matches!(self, Transition::Lost { .. })
    }

    /// One-line description for the tray status row.
    pub fn describe(&self) -> Option<String> {
        match self {
            Transition::Unchanged => None,
            // The tray only knows that it cannot reach the service: one that is busy,
            // restarting or being updated may still be protecting, so this must not say
            // that protection stopped.
            Transition::Lost { .. } => Some(
                "서비스 연결 끊김 — 보호 상태 확인 안 됨 (자동 재연결을 기다리는 중)".to_string(),
            ),
            Transition::Restored {
                outage,
                failed_polls,
            } => Some(format!(
                "서비스 재연결됨 — {}초 끊겼다가 돌아왔습니다 (실패 {}회)",
                format_secs(*outage),
                failed_polls
            )),
        }
    }
}

impl fmt::Display for Transition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Transition::Unchanged => f.write_str("unchanged"),
            Transition::Lost { detail } => write!(f, "lost ({detail})"),
            Transition::Restored {
                outage,
                failed_polls,
            } => write!(
                f,
                "restored (outage={}s failed_polls={failed_polls})",
                format_secs(*outage)
            ),
        }
    }
}

/// Connection history of one tray process.
///
/// `online` starts as `None` ("no answer yet"), so the first failed poll is reported as
/// [`Transition::Lost`] — the user should learn that the service was never reached, not only
/// that a working connection dropped. A failed poll while already offline is
/// [`Transition::Unchanged`]: the shield already says so and the log must not gain a line
/// every two seconds.
#[derive(Debug, Default, Clone)]
pub struct ReconnectTracker {
    online: Option<bool>,
    offline_since: Option<Instant>,
    failed_polls: u32,
    outages: u32,
    restores: u32,
    total_offline: Duration,
    last_outage: Option<Duration>,
    last_detail: Option<String>,
}

// The Windows tray loop is the only caller; the accessors below exist so the headless dump and
// the tests can read the same state. The allow keeps the platform-independent module free of
// `#[cfg]` on every getter.
#[allow(dead_code)]
impl ReconnectTracker {
    /// A fresh tracker (the tray at start-up).
    pub fn new() -> Self {
        Self::default()
    }

    /// Folds one poll into the state and reports what changed.
    pub fn observe(&mut self, online: bool, detail: Option<&str>, now: Instant) -> Transition {
        if online {
            let was_offline = self.online == Some(false);
            let outage = self
                .offline_since
                .map(|since| now.saturating_duration_since(since))
                .unwrap_or_default();
            let failed_polls = std::mem::take(&mut self.failed_polls);
            self.online = Some(true);
            self.offline_since = None;
            self.last_detail = None;
            if was_offline {
                self.restores = self.restores.saturating_add(1);
                self.total_offline += outage;
                self.last_outage = Some(outage);
                return Transition::Restored {
                    outage,
                    failed_polls,
                };
            }
            return Transition::Unchanged;
        }

        let first = self.online != Some(false);
        self.online = Some(false);
        self.failed_polls = self.failed_polls.saturating_add(1);
        if first {
            self.outages = self.outages.saturating_add(1);
            self.offline_since = Some(now);
        }
        let detail = detail
            .map(str::to_string)
            .or_else(|| self.last_detail.clone())
            .unwrap_or_else(|| "서비스가 응답하지 않습니다".to_string());
        self.last_detail = Some(detail.clone());
        if first {
            Transition::Lost { detail }
        } else {
            Transition::Unchanged
        }
    }

    /// `Some(true)` when the service answered the last poll, `None` before the first answer.
    pub fn is_online(&self) -> Option<bool> {
        self.online
    }

    /// How many separate outages this process has seen.
    pub fn outages(&self) -> u32 {
        self.outages
    }

    /// How many times the connection came back.
    pub fn restores(&self) -> u32 {
        self.restores
    }

    /// Length of the last completed outage.
    pub fn last_outage(&self) -> Option<Duration> {
        self.last_outage
    }

    /// How many polls have failed since the last answer (0 while online).
    pub fn failed_polls(&self) -> u32 {
        self.failed_polls
    }

    /// The connection is down right now.
    pub fn is_offline(&self) -> bool {
        self.online == Some(false)
    }

    /// Length of the outage in progress, when there is one.
    pub fn current_outage(&self, now: Instant) -> Option<Duration> {
        self.offline_since
            .map(|since| now.saturating_duration_since(since))
    }

    /// `online=true outages=1 restores=1 last_outage_ms=4000 failed_polls=0` for the
    /// headless dump and the log line.
    pub fn summary(&self) -> String {
        format!(
            "online={} outages={} restores={} last_outage_ms={} total_offline_ms={} failed_polls={}",
            match self.online {
                Some(true) => "true",
                Some(false) => "false",
                None => "unknown",
            },
            self.outages,
            self.restores,
            self.last_outage()
                .map(|outage| outage.as_millis().to_string())
                .unwrap_or_else(|| "-".to_string()),
            self.total_offline.as_millis(),
            self.failed_polls
        )
    }
}

/// Seconds with at most one decimal, for a sentence a person reads.
fn format_secs(outage: Duration) -> String {
    let secs = outage.as_secs_f64();
    if secs >= 10.0 || secs.fract() < 0.05 {
        format!("{:.0}", secs)
    } else {
        format!("{:.1}", secs)
    }
}

/// The scripted sequence `--reconnect-selftest` prints.
///
/// The same steps the Windows smoke test asserts, without a service: a fresh tray that polls
/// a stopped service, the service starts, an SCM restart drops it again, and it comes back.
/// Deterministic because every instant is fixed.
pub fn selftest_lines() -> Vec<String> {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let mut tracker = ReconnectTracker::new();
    let mut lines = Vec::new();
    let script: [(u64, bool, &str); 7] = [
        (0, false, "pipe unavailable"),
        (2_000, false, "pipe unavailable"),
        (4_000, true, ""),
        (6_000, true, ""),
        (8_000, false, "pipe unavailable"),
        (10_000, false, "pipe unavailable"),
        (12_000, true, ""),
    ];
    for (ms, online, detail) in script {
        let transition = tracker.observe(online, if online { None } else { Some(detail) }, at(ms));
        let kind = if transition.is_lost() {
            "lost"
        } else if transition.is_restored() {
            "restored"
        } else {
            "unchanged"
        };
        let numbers = match &transition {
            Transition::Restored {
                outage,
                failed_polls,
            } => format!(
                " outage_ms={} failed_polls={failed_polls}",
                outage.as_millis()
            ),
            _ => String::new(),
        };
        lines.push(format!("t={ms}ms poll online={online} -> {kind}{numbers}"));
        if let Some(sentence) = transition.describe() {
            lines.push(format!("  status={sentence}"));
        }
    }
    lines.push(format!("summary {}", tracker.summary()));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One clock for a whole test: `Instant::now() + n` in every call would add the elapsed
    /// microseconds of the test itself to the outage length.
    fn clock() -> Instant {
        Instant::now()
    }

    fn at(t0: Instant, ms: u64) -> Instant {
        t0 + Duration::from_millis(ms)
    }

    #[test]
    fn a_service_that_starts_late_is_announced_once() {
        let t0 = clock();
        let mut tracker = ReconnectTracker::new();
        assert!(tracker
            .observe(false, Some("pipe unavailable"), at(t0, 0))
            .is_lost());
        // Every further failed poll is silent: the shield already shows the outage.
        assert_eq!(
            tracker.observe(false, Some("pipe unavailable"), at(t0, 2_000)),
            Transition::Unchanged
        );
        let restored = tracker.observe(true, None, at(t0, 4_000));
        assert_eq!(
            restored,
            Transition::Restored {
                outage: Duration::from_millis(4_000),
                failed_polls: 2
            }
        );
        assert_eq!(tracker.outages(), 1);
        assert_eq!(tracker.restores(), 1);
        assert_eq!(tracker.is_online(), Some(true));
    }

    #[test]
    fn a_healthy_tray_reports_nothing() {
        let t0 = clock();
        let mut tracker = ReconnectTracker::new();
        assert_eq!(
            tracker.observe(true, None, at(t0, 0)),
            Transition::Unchanged
        );
        assert_eq!(
            tracker.observe(true, None, at(t0, 2_000)),
            Transition::Unchanged
        );
        assert_eq!(tracker.outages(), 0);
        assert_eq!(tracker.restores(), 0);
        assert!(tracker.summary().contains("online=true"));
    }

    #[test]
    fn an_scm_restart_is_one_outage_with_a_measurable_length() {
        // The Wave 6 scenario: the service is restarted under the tray (a crash the SCM
        // restarts, or an MSI upgrade). The tray must recover on its own and say so.
        let t0 = clock();
        let mut tracker = ReconnectTracker::new();
        tracker.observe(true, None, at(t0, 0));
        assert!(tracker
            .observe(false, Some("pipe unavailable"), at(t0, 2_000))
            .is_lost());
        for step in 1..=5u32 {
            assert_eq!(
                tracker.observe(
                    false,
                    Some("pipe unavailable"),
                    at(t0, 2_000 + u64::from(step) * 2_000)
                ),
                Transition::Unchanged
            );
        }
        let restored = tracker.observe(true, None, at(t0, 14_000));
        assert_eq!(
            restored,
            Transition::Restored {
                outage: Duration::from_millis(12_000),
                failed_polls: 6
            }
        );
        let sentence = restored.describe().expect("a sentence for the status row");
        assert!(sentence.contains("재연결"), "{sentence}");
        assert!(sentence.contains("12"), "{sentence}");
        assert_eq!(tracker.failed_polls(), 0);
    }

    #[test]
    fn access_denied_keeps_the_reason_for_the_doctor() {
        let t0 = clock();
        let mut tracker = ReconnectTracker::new();
        let transition = tracker.observe(false, Some("pipe access denied: 관리자 권한"), at(t0, 0));
        let Transition::Lost { detail } = transition else {
            panic!("expected a lost transition");
        };
        assert!(detail.contains("access denied"), "{detail}");
        // A later poll without a detail keeps the last one, so the tray sentence stays useful.
        assert_eq!(
            tracker.observe(false, None, at(t0, 2_000)),
            Transition::Unchanged
        );
        assert!(tracker.is_offline());
        assert_eq!(
            tracker.current_outage(at(t0, 6_000)),
            Some(Duration::from_millis(6_000))
        );
    }

    #[test]
    fn a_lost_connection_does_not_claim_that_protection_stopped() {
        // A failed poll is all the tray knows: the service may be busy, restarting or being
        // updated and still protecting.
        let mut tracker = ReconnectTracker::new();
        let lost = tracker.observe(false, Some("pipe unavailable"), clock());
        let sentence = lost.describe().expect("a sentence for the status row");
        assert!(sentence.contains("서비스 연결 끊김"), "{sentence}");
        assert!(sentence.contains("확인 안 됨"), "{sentence}");
        assert!(!sentence.contains("멈춰"), "{sentence}");
    }

    #[test]
    fn the_scripted_selftest_covers_two_outages() {
        let lines = selftest_lines();
        assert!(lines
            .iter()
            .any(|line| line.contains("restored outage_ms=4000")));
        assert!(lines
            .iter()
            .any(|line| line.contains("restored outage_ms=4000 failed_polls=2")));
        let summary = lines.last().expect("summary");
        assert!(summary.contains("outages=2"), "{summary}");
        assert!(summary.contains("restores=2"), "{summary}");
        assert!(summary.contains("online=true"), "{summary}");
    }
}
