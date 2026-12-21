//! Weighted behavioural scoring over a 10-second sliding window.
//!
//! Each detection signal adds a weight to the process that produced it. A process
//! (and the process group it belongs to, so multi-process encryption cannot split
//! the score across children) is classified as:
//!
//! | Score | Severity | Response |
//! | :--- | :--- | :--- |
//! | `>= 100` | [`Severity::Critical`] | suspend + network isolation + dump |
//! | `60..100` | [`Severity::Suspicious`] | hash lookup / YARA scan, watch closer |
//! | `< 60` | [`Severity::Normal`] | decays as events leave the window |
//!
//! Events older than the window are dropped, so a single weak signal can never
//! accumulate into a false positive forever. The per-process ring buffer is capped
//! ([`MAX_EVENTS_PER_PROCESS`]) to keep memory bounded (KH-003).

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::traits::ProcessGroupId;

/// Sliding window length in milliseconds (10 seconds, per TDD 3.1.B).
pub const WINDOW_MS: u64 = 10_000;
/// Score at which a process is frozen (`CRITICAL`).
pub const CRITICAL_THRESHOLD: u32 = 100;
/// Score at which a process becomes `SUSPICIOUS`.
pub const SUSPICIOUS_THRESHOLD: u32 = 60;
/// Upper bound on retained events per process.
pub const MAX_EVENTS_PER_PROCESS: usize = 64;

/// How far the wall clock may step backwards before the window is re-based.
///
/// The service's `now_ms()` is `SystemTime`, not `Instant`, so the clock a score is measured
/// against can move backwards: a time-service correction, a user setting the clock, a VM
/// resumed from a snapshot, a laptop that sat a week without its RTC battery. Every expiry test
/// in this module is `now.saturating_sub(event.at_ms) >= window`, and `saturating_sub` answers
/// zero for an event *ahead* of `now` — so a step backwards does not cause a small error, it
/// holds the window open: a process that touched a canary a second before the jump stays at
/// 100 forever, [`BehavioralScorer::purge_expired`] never releases it, and the program the user
/// resumed is frozen again on every resume (KH-019's loop, from a cause it never saw).
///
/// Two seconds is the tolerance for out-of-order delivery: events queued by one thread while
/// another advances the clock are clamped to the newest timestamp instead of re-basing the
/// window. A step larger than that is treated as a new timeline, and evidence recorded on the
/// other side of it is dropped — the window is rebuilt by the next event, while a window that
/// cannot close keeps freezing innocent programs.
pub const CLOCK_REWIND_TOLERANCE_MS: u64 = 2_000;

/// Upper bound on the number of processes the scorer tracks at once.
///
/// One map entry per PID is small, but a machine that runs for weeks and a tool that spawns
/// thousands of short-lived processes (a `cargo build`, an installer, an archive extractor
/// unpacking sources) would otherwise leave an entry behind for every process that ever
/// touched a protected folder. Expired windows are purged first; only then is the entry with
/// the oldest event evicted, so the cap never changes a decision inside the window that
/// matters (hardening wave 6, KH-084).
pub const MAX_TRACKED_PROCESSES: usize = 4_096;

/// Detection signals and their TDD weights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    /// Registered canary file was written, renamed or deleted.
    CanaryModify,
    /// Someone tried to terminate a BlackWall watchdog / decoy.
    WatchdogKillAttempt,
    /// `vssadmin delete shadows`, `wbadmin delete catalog`, `bcdedit recoveryenabled No`, ...
    RecoveryDisableCmd,
    /// SHA-256 hit in the local IOC DB or a `yara-x` rule match.
    ThreatIntelOrYaraMatch,
    /// Outbound connection to a known C2 indicator.
    C2NetworkAttempt,
    /// 15+ distinct files written in 5 s, or a bulk extension change.
    MassModifyOrExtChange,
    /// Sampled entropy jumped to >= 7.2 bits/byte (delta >= 1.5).
    EntropySpike,
    /// Phase 4 (Task 4-2): a credential honey-token was opened with data-read access.
    ReadCanaryAccess,
    /// Phase 4 (Task 4-4): the minifilter denied a volume lock/dismount/direct write.
    VolumeTamper,
    /// Phase 4 (Task 4-3): one attack tree opened 50+ distinct protected files inside the
    /// window. Capped at one occurrence per process group per window — never freezes alone.
    MassUniqueRead,
    /// Phase 4 (Task 4-3): an exfiltration suspect tree holds an active external session.
    ExfilOutboundConfirmed,
    /// Phase 4 (Task 4-4): a file with a known magic header lost it and its first 4 KiB
    /// became high entropy (intermittent header destruction). +45 per destroyed file.
    HeaderDestruction,
}

impl Signal {
    /// All signals, ordered by descending weight.
    pub const ALL: [Signal; 12] = [
        Signal::CanaryModify,
        Signal::ThreatIntelOrYaraMatch,
        Signal::ReadCanaryAccess,
        Signal::VolumeTamper,
        Signal::RecoveryDisableCmd,
        Signal::WatchdogKillAttempt,
        Signal::C2NetworkAttempt,
        Signal::ExfilOutboundConfirmed,
        Signal::MassModifyOrExtChange,
        Signal::MassUniqueRead,
        Signal::EntropySpike,
        Signal::HeaderDestruction,
    ];

    /// Weight contributed by one occurrence of the signal.
    ///
    /// `RecoveryDisableCmd` was raised from 80 to 100 in Phase 4 (brief §2): a recovery-disable
    /// command from an untrusted process must freeze on the first command, not stay
    /// `Suspicious` waiting for a second signal. The cost is that a false positive on the
    /// matcher would freeze immediately — which is why the matcher rejects every normal
    /// command (`vssadmin list shadows`, `bcdedit /enum`, `recoveryenabled Yes`, ...) and is
    /// covered by tests for each.
    pub const fn weight(self) -> u32 {
        match self {
            Signal::CanaryModify
            | Signal::ThreatIntelOrYaraMatch
            | Signal::ReadCanaryAccess
            | Signal::VolumeTamper
            | Signal::RecoveryDisableCmd => 100,
            Signal::WatchdogKillAttempt => 90,
            Signal::C2NetworkAttempt => 75,
            Signal::ExfilOutboundConfirmed => 65,
            Signal::MassModifyOrExtChange => 50,
            Signal::MassUniqueRead | Signal::EntropySpike | Signal::HeaderDestruction => 45,
        }
    }

    /// Stable snake_case code used on the wire and in incident reports.
    pub const fn code(self) -> &'static str {
        match self {
            Signal::CanaryModify => "canary_modify",
            Signal::WatchdogKillAttempt => "watchdog_kill_attempt",
            Signal::RecoveryDisableCmd => "recovery_disable_cmd",
            Signal::ThreatIntelOrYaraMatch => "threat_intel_or_yara_match",
            Signal::C2NetworkAttempt => "c2_network_attempt",
            Signal::MassModifyOrExtChange => "mass_modify_or_ext_change",
            Signal::EntropySpike => "entropy_spike",
            Signal::ReadCanaryAccess => "read_canary_access",
            Signal::VolumeTamper => "volume_tamper",
            Signal::MassUniqueRead => "mass_unique_read",
            Signal::ExfilOutboundConfirmed => "exfil_outbound_confirmed",
            Signal::HeaderDestruction => "header_destruction",
        }
    }

    /// Parses a [`Signal::code`] back into a signal.
    pub fn from_code(code: &str) -> Option<Self> {
        Signal::ALL.into_iter().find(|signal| signal.code() == code)
    }
}

/// Severity derived from a score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Below the suspicious threshold.
    Normal,
    /// `60..100`: enrich and watch.
    Suspicious,
    /// `>= 100`: freeze, isolate and dump.
    Critical,
}

impl Severity {
    /// Classifies a score with the default thresholds.
    pub fn from_score(score: u32) -> Self {
        if score >= CRITICAL_THRESHOLD {
            Severity::Critical
        } else if score >= SUSPICIOUS_THRESHOLD {
            Severity::Suspicious
        } else {
            Severity::Normal
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Severity::Normal => "normal",
            Severity::Suspicious => "suspicious",
            Severity::Critical => "critical",
        };
        f.write_str(text)
    }
}

/// Tunable thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScorerConfig {
    /// Sliding window length.
    pub window_ms: u64,
    /// Score that means `CRITICAL`.
    pub critical_threshold: u32,
    /// Score that means `SUSPICIOUS`.
    pub suspicious_threshold: u32,
    /// Retained events per process.
    pub max_events_per_process: usize,
    /// Tracked processes at once (see [`MAX_TRACKED_PROCESSES`]).
    pub max_tracked_processes: usize,
}

impl Default for ScorerConfig {
    fn default() -> Self {
        Self {
            window_ms: WINDOW_MS,
            critical_threshold: CRITICAL_THRESHOLD,
            suspicious_threshold: SUSPICIOUS_THRESHOLD,
            max_events_per_process: MAX_EVENTS_PER_PROCESS,
            max_tracked_processes: MAX_TRACKED_PROCESSES,
        }
    }
}

/// One scored event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoreEvent {
    /// Signal that fired.
    pub signal: Signal,
    /// Monotonic milliseconds.
    pub at_ms: u64,
}

/// Weighted occurrences of one signal inside the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalContribution {
    /// Signal.
    pub signal: Signal,
    /// Weight of a single occurrence.
    pub weight: u32,
    /// Occurrences inside the window.
    pub occurrences: u32,
}

/// Score of one process at a point in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScoreSnapshot {
    /// Process ID.
    pub pid: u32,
    /// Group the process is scored under.
    pub group: ProcessGroupId,
    /// Sum of weights inside the window (saturating).
    pub score: u32,
    /// Severity for that score.
    pub severity: Severity,
    /// Per-signal breakdown, highest weight first.
    pub contributions: Vec<SignalContribution>,
    /// Number of events inside the window.
    pub event_count: usize,
    /// Oldest event still counted.
    pub oldest_event_ms: Option<u64>,
    /// When the last counted event leaves the window.
    pub expires_at_ms: Option<u64>,
}

/// Score of a process group at a point in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupScore {
    /// Group ID.
    pub group: ProcessGroupId,
    /// Sum of the latest per-process scores in the group.
    pub score: u32,
    /// Severity for that score.
    pub severity: Severity,
    /// PIDs that contributed.
    pub pids: Vec<u32>,
    /// Per-signal breakdown.
    pub contributions: Vec<SignalContribution>,
    /// When the group score returns to zero (latest per-process expiry).
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct ProcessState {
    group: ProcessGroupId,
    events: VecDeque<ScoreEvent>,
}

impl ProcessState {
    fn new(group: ProcessGroupId) -> Self {
        Self {
            group,
            events: VecDeque::new(),
        }
    }

    fn prune(&mut self, now_ms: u64, window_ms: u64) {
        while let Some(front) = self.events.front() {
            if now_ms.saturating_sub(front.at_ms) >= window_ms {
                self.events.pop_front();
            } else {
                break;
            }
        }
    }

    fn expired(&self, now_ms: u64, window_ms: u64) -> bool {
        match self.events.back() {
            Some(last) => now_ms.saturating_sub(last.at_ms) >= window_ms,
            None => true,
        }
    }
}

/// A backwards clock step the scorer absorbed, waiting to be logged once.
///
/// It is a fact about the machine, not about a process: without it a user asking "why was this
/// frozen again" has no way to see that the ten-second window was measured across a clock
/// jump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockRewind {
    /// The clock value the window was re-based to.
    pub at_ms: u64,
    /// Events dropped because they were in the future of the new timeline.
    pub dropped: u64,
    /// How many rewinds the scorer has absorbed.
    pub rewinds: u64,
}

/// Sliding-window weighted scorer.
#[derive(Debug, Clone)]
pub struct BehavioralScorer {
    config: ScorerConfig,
    processes: HashMap<u32, ProcessState>,
    /// Highest timestamp this scorer has seen; the clock a later event is compared with.
    last_seen_ms: u64,
    /// How many backwards steps were absorbed.
    rewinds: u64,
    /// Events dropped by those steps.
    dropped_on_rewind: u64,
    /// The newest step, kept until the service logs it.
    pending_rewind: Option<ClockRewind>,
}

impl Default for BehavioralScorer {
    fn default() -> Self {
        Self::new()
    }
}

impl BehavioralScorer {
    /// Scorer with the TDD defaults (10 s window, 100 / 60 thresholds).
    pub fn new() -> Self {
        Self::with_config(ScorerConfig::default())
    }

    /// Scorer with custom thresholds.
    pub fn with_config(config: ScorerConfig) -> Self {
        Self {
            config,
            processes: HashMap::new(),
            last_seen_ms: 0,
            rewinds: 0,
            dropped_on_rewind: 0,
            pending_rewind: None,
        }
    }

    /// The clock this call is measured against, after absorbing a backwards step.
    fn observe_clock(&mut self, now_ms: u64) -> u64 {
        if now_ms.saturating_add(CLOCK_REWIND_TOLERANCE_MS) < self.last_seen_ms {
            let mut dropped = 0usize;
            for state in self.processes.values_mut() {
                let before = state.events.len();
                state.events.retain(|event| event.at_ms <= now_ms);
                dropped += before - state.events.len();
            }
            self.rewinds = self.rewinds.saturating_add(1);
            self.dropped_on_rewind = self.dropped_on_rewind.saturating_add(dropped as u64);
            self.last_seen_ms = now_ms;
            self.pending_rewind = Some(ClockRewind {
                at_ms: now_ms,
                dropped: dropped as u64,
                rewinds: self.rewinds,
            });
            return now_ms;
        }
        // A step that is small, or a caller handing events out of order, is clamped to the
        // newest timestamp: the ring buffer stays sorted, which is what `prune` assumes.
        let now_ms = now_ms.max(self.last_seen_ms);
        self.last_seen_ms = now_ms;
        now_ms
    }

    /// Takes the last backwards step so the service can log it once.
    pub fn take_clock_rewind(&mut self) -> Option<ClockRewind> {
        self.pending_rewind.take()
    }

    /// How many backwards clock steps this scorer has absorbed.
    pub fn clock_rewinds(&self) -> u64 {
        self.rewinds
    }

    /// Events dropped because they were ahead of the clock after a step backwards.
    pub fn dropped_on_rewind(&self) -> u64 {
        self.dropped_on_rewind
    }

    /// Current configuration.
    pub fn config(&self) -> ScorerConfig {
        self.config
    }

    /// Records a signal for `pid` in `group` and returns the refreshed snapshot.
    pub fn record(
        &mut self,
        pid: u32,
        group: ProcessGroupId,
        signal: Signal,
        at_ms: u64,
    ) -> ScoreSnapshot {
        let config = self.config;
        // The wall clock can step backwards; every expiry below trusts `at_ms`, so it is
        // measured against the newest timestamp this scorer has seen (see
        // [`CLOCK_REWIND_TOLERANCE_MS`]).
        let at_ms = self.observe_clock(at_ms);
        if !self.processes.contains_key(&pid)
            && self.processes.len() >= config.max_tracked_processes
        {
            // Make room without losing a live window: purge first, then evict the process
            // whose newest event is the oldest.
            self.purge_expired(at_ms);
            if self.processes.len() >= config.max_tracked_processes {
                if let Some(stale) = self
                    .processes
                    .iter()
                    .min_by_key(|(_, state)| {
                        state.events.back().map(|event| event.at_ms).unwrap_or(0)
                    })
                    .map(|(pid, _)| *pid)
                {
                    self.processes.remove(&stale);
                }
            }
        }
        let state = self
            .processes
            .entry(pid)
            .or_insert_with(|| ProcessState::new(group));
        state.group = group;
        state.prune(at_ms, config.window_ms);
        while state.events.len() >= config.max_events_per_process {
            state.events.pop_front();
        }
        state.events.push_back(ScoreEvent { signal, at_ms });

        self.snapshot(pid, at_ms)
            .expect("snapshot right after recording an event")
    }

    /// Records a signal for a process that is its own group root.
    pub fn record_for_pid(&mut self, pid: u32, signal: Signal, at_ms: u64) -> ScoreSnapshot {
        self.record(pid, ProcessGroupId::for_pid(pid), signal, at_ms)
    }

    /// Score of `pid` at `now_ms` (expired events are ignored, not removed).
    pub fn snapshot(&self, pid: u32, now_ms: u64) -> Option<ScoreSnapshot> {
        let state = self.processes.get(&pid)?;
        let window_ms = self.config.window_ms;
        let mut score = 0u32;
        let mut occurrences: HashMap<Signal, u32> = HashMap::new();
        let mut event_count = 0usize;
        let mut oldest = None;
        let mut newest = None;

        for event in &state.events {
            if now_ms.saturating_sub(event.at_ms) >= window_ms {
                continue;
            }
            score = score.saturating_add(event.signal.weight());
            *occurrences.entry(event.signal).or_insert(0) += 1;
            event_count += 1;
            oldest = Some(oldest.map_or(event.at_ms, |value: u64| value.min(event.at_ms)));
            newest = Some(newest.map_or(event.at_ms, |value: u64| value.max(event.at_ms)));
        }

        if event_count == 0 {
            return None;
        }

        Some(ScoreSnapshot {
            pid,
            group: state.group,
            score,
            severity: Severity::from_score(score),
            contributions: contributions_from(occurrences),
            event_count,
            oldest_event_ms: oldest,
            expires_at_ms: newest.map(|last| last.saturating_add(window_ms)),
        })
    }

    /// Sum of the per-process scores of every process in `group`.
    pub fn group_score(&self, group: ProcessGroupId, now_ms: u64) -> GroupScore {
        let mut pids = Vec::new();
        let mut total = 0u32;
        let mut occurrences: HashMap<Signal, u32> = HashMap::new();
        let mut expires_at = None;
        let window_ms = self.config.window_ms;

        for (pid, state) in &self.processes {
            if state.group != group {
                continue;
            }
            let mut process_score = 0u32;
            for event in &state.events {
                if now_ms.saturating_sub(event.at_ms) >= window_ms {
                    continue;
                }
                process_score = process_score.saturating_add(event.signal.weight());
                *occurrences.entry(event.signal).or_insert(0) += 1;
                let expiring = event.at_ms.saturating_add(window_ms);
                expires_at = Some(expires_at.map_or(expiring, |value: u64| value.max(expiring)));
            }
            if process_score > 0 {
                total = total.saturating_add(process_score);
                pids.push(*pid);
            }
        }

        pids.sort_unstable();
        GroupScore {
            group,
            score: total,
            severity: Severity::from_score(total),
            pids,
            contributions: contributions_from(occurrences),
            expires_at_ms: expires_at,
        }
    }

    /// Score of `pid` at `now_ms`, or `0` when it has no events inside the window.
    pub fn score(&self, pid: u32, now_ms: u64) -> u32 {
        self.snapshot(pid, now_ms)
            .map_or(0, |snapshot| snapshot.score)
    }

    /// Drops events and process entries that have fully expired.
    ///
    /// Returns the number of process entries removed.
    pub fn purge_expired(&mut self, now_ms: u64) -> usize {
        let now_ms = self.observe_clock(now_ms);
        let window_ms = self.config.window_ms;
        let before = self.processes.len();
        self.processes.retain(|_, state| {
            state.prune(now_ms, window_ms);
            !state.expired(now_ms, window_ms)
        });
        before - self.processes.len()
    }

    /// Number of processes currently tracked (including empty ones).
    pub fn tracked_processes(&self) -> usize {
        self.processes.len()
    }
}

fn contributions_from(occurrences: HashMap<Signal, u32>) -> Vec<SignalContribution> {
    let mut contributions: Vec<SignalContribution> = occurrences
        .into_iter()
        .map(|(signal, count)| SignalContribution {
            signal,
            weight: signal.weight(),
            occurrences: count,
        })
        .collect();
    contributions.sort_by(|a, b| {
        b.weight
            .cmp(&a.weight)
            .then_with(|| a.signal.code().cmp(b.signal.code()))
    });
    contributions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weights_match_tdd_table() {
        assert_eq!(Signal::CanaryModify.weight(), 100);
        assert_eq!(Signal::WatchdogKillAttempt.weight(), 90);
        assert_eq!(Signal::RecoveryDisableCmd.weight(), 100);
        assert_eq!(Signal::ThreatIntelOrYaraMatch.weight(), 100);
        assert_eq!(Signal::C2NetworkAttempt.weight(), 75);
        assert_eq!(Signal::MassModifyOrExtChange.weight(), 50);
        assert_eq!(Signal::EntropySpike.weight(), 45);
        assert_eq!(Signal::ReadCanaryAccess.weight(), 100);
        assert_eq!(Signal::VolumeTamper.weight(), 100);
        assert_eq!(Signal::MassUniqueRead.weight(), 45);
        assert_eq!(Signal::ExfilOutboundConfirmed.weight(), 65);
        assert_eq!(Signal::HeaderDestruction.weight(), 45);
    }

    #[test]
    fn phase4_combinations_land_on_the_documented_thresholds() {
        // Exfil: mass read alone never reaches suspicious; read + outbound is critical (110).
        let mut scorer = BehavioralScorer::new();
        scorer.record_for_pid(31, Signal::MassUniqueRead, 1_000);
        assert_eq!(scorer.score(31, 1_500), 45);
        assert_eq!(Severity::from_score(45), Severity::Normal);
        scorer.record_for_pid(31, Signal::ExfilOutboundConfirmed, 1_100);
        assert_eq!(scorer.score(31, 1_500), 110);
        assert_eq!(Severity::from_score(110), Severity::Critical);

        // Header destruction: one file 45, two 90 (suspicious), three 135 (critical).
        let mut scorer = BehavioralScorer::new();
        assert_eq!(
            scorer
                .record_for_pid(32, Signal::HeaderDestruction, 1_000)
                .score,
            45
        );
        assert_eq!(
            scorer
                .record_for_pid(32, Signal::HeaderDestruction, 1_100)
                .score,
            90
        );
        assert_eq!(
            scorer
                .record_for_pid(32, Signal::HeaderDestruction, 1_200)
                .score,
            135
        );
    }

    #[test]
    fn severity_thresholds_are_inclusive_at_the_boundaries() {
        assert_eq!(Severity::from_score(0), Severity::Normal);
        assert_eq!(Severity::from_score(59), Severity::Normal);
        assert_eq!(Severity::from_score(60), Severity::Suspicious);
        assert_eq!(Severity::from_score(99), Severity::Suspicious);
        assert_eq!(Severity::from_score(100), Severity::Critical);
        assert_eq!(Severity::from_score(1000), Severity::Critical);
    }

    #[test]
    fn canary_modify_alone_triggers_critical() {
        let mut scorer = BehavioralScorer::new();
        let snapshot = scorer.record_for_pid(4242, Signal::CanaryModify, 1_000);

        assert_eq!(snapshot.score, 100);
        assert_eq!(snapshot.severity, Severity::Critical);
        assert_eq!(snapshot.pid, 4242);
        assert_eq!(snapshot.group, ProcessGroupId::for_pid(4242));
        assert_eq!(snapshot.event_count, 1);
        assert_eq!(snapshot.oldest_event_ms, Some(1_000));
        assert_eq!(snapshot.expires_at_ms, Some(11_000));
        assert_eq!(snapshot.contributions.len(), 1);
        assert_eq!(snapshot.contributions[0].signal, Signal::CanaryModify);
    }

    #[test]
    fn mass_modify_plus_entropy_spike_is_suspicious_not_critical() {
        let mut scorer = BehavioralScorer::new();
        scorer.record_for_pid(11, Signal::MassModifyOrExtChange, 1_000);
        let snapshot = scorer.record_for_pid(11, Signal::EntropySpike, 2_000);

        assert_eq!(snapshot.score, 95);
        assert_eq!(snapshot.severity, Severity::Suspicious);
        assert_eq!(snapshot.contributions.len(), 2);
        assert_eq!(
            snapshot.contributions[0].signal,
            Signal::MassModifyOrExtChange
        );
    }

    #[test]
    fn score_alone_is_normal() {
        let mut scorer = BehavioralScorer::new();
        let snapshot = scorer.record_for_pid(11, Signal::MassModifyOrExtChange, 1_000);
        assert_eq!(snapshot.score, 50);
        assert_eq!(snapshot.severity, Severity::Normal);
    }

    #[test]
    fn events_decay_exactly_after_the_ten_second_window() {
        let mut scorer = BehavioralScorer::new();
        scorer.record_for_pid(7, Signal::MassModifyOrExtChange, 1_000);

        assert_eq!(scorer.score(7, 10_999), 50);
        assert_eq!(scorer.score(7, 11_000), 0);
        assert!(scorer.snapshot(7, 11_000).is_none());
    }

    #[test]
    fn ring_buffer_keeps_only_the_newest_events() {
        let mut scorer = BehavioralScorer::new();
        let mut last = None;
        for tick in 0..100u64 {
            last = Some(scorer.record_for_pid(3, Signal::EntropySpike, tick));
        }
        let snapshot = last.expect("recorded");
        assert_eq!(snapshot.event_count, MAX_EVENTS_PER_PROCESS);
        assert_eq!(snapshot.score, MAX_EVENTS_PER_PROCESS as u32 * 45);
        assert_eq!(
            snapshot.oldest_event_ms,
            Some(100 - MAX_EVENTS_PER_PROCESS as u64)
        );
    }

    #[test]
    fn process_group_sums_split_children_into_one_critical_score() {
        let mut scorer = BehavioralScorer::new();
        let group = ProcessGroupId(50);
        scorer.record(101, group, Signal::MassModifyOrExtChange, 1_000);
        scorer.record(102, group, Signal::MassModifyOrExtChange, 1_100);

        assert_eq!(scorer.score(101, 2_000), 50);
        assert_eq!(scorer.score(102, 2_000), 50);

        let group_score = scorer.group_score(group, 2_000);
        assert_eq!(group_score.score, 100);
        assert_eq!(group_score.severity, Severity::Critical);
        assert_eq!(group_score.pids, vec![101, 102]);
        assert_eq!(group_score.contributions.len(), 1);
        assert_eq!(group_score.contributions[0].occurrences, 2);
        assert_eq!(group_score.expires_at_ms, Some(11_100));
    }

    #[test]
    fn duplicate_signals_are_aggregated_in_the_breakdown() {
        let mut scorer = BehavioralScorer::new();
        scorer.record_for_pid(9, Signal::EntropySpike, 1_000);
        scorer.record_for_pid(9, Signal::EntropySpike, 2_000);
        let snapshot = scorer
            .record_for_pid(9, Signal::CanaryModify, 3_000)
            .clone();

        assert_eq!(snapshot.score, 190);
        assert_eq!(snapshot.contributions.len(), 2);
        assert_eq!(snapshot.contributions[0].signal, Signal::CanaryModify);
        assert_eq!(snapshot.contributions[1].occurrences, 2);
        assert_eq!(snapshot.contributions[1].weight, 45);
    }

    #[test]
    fn purge_expired_releases_stale_processes() {
        let mut scorer = BehavioralScorer::new();
        scorer.record_for_pid(1, Signal::MassModifyOrExtChange, 1_000);
        scorer.record_for_pid(2, Signal::EntropySpike, 9_000);
        assert_eq!(scorer.tracked_processes(), 2);

        assert_eq!(scorer.purge_expired(11_000), 1);
        assert_eq!(scorer.tracked_processes(), 1);
        assert_eq!(scorer.score(1, 11_000), 0);
        assert_eq!(scorer.score(2, 11_000), 45);

        assert_eq!(scorer.purge_expired(100_000), 1);
        assert_eq!(scorer.tracked_processes(), 0);
    }

    #[test]
    fn signal_codes_round_trip() {
        for signal in Signal::ALL {
            assert_eq!(Signal::from_code(signal.code()), Some(signal));
        }
        assert_eq!(Signal::from_code("nope"), None);
    }

    #[test]
    fn a_ten_thousand_process_burst_keeps_the_map_bounded() {
        let mut scorer = BehavioralScorer::with_config(ScorerConfig {
            max_tracked_processes: 128,
            ..ScorerConfig::default()
        });
        // A build/extract burst: 10,000 distinct PIDs inside one window.
        for pid in 0..10_000u32 {
            scorer.record_for_pid(pid, Signal::EntropySpike, u64::from(pid));
            assert!(
                scorer.tracked_processes() <= 128,
                "the map must never pass the cap (pid {pid})"
            );
        }
        // The newest processes — the live windows — are the ones that survive.
        assert!(scorer.snapshot(9_999, 10_000).is_some());
        assert!(scorer.snapshot(0, 10_000).is_none());
    }

    #[test]
    fn expired_windows_are_purged_before_a_live_one_is_evicted() {
        let mut scorer = BehavioralScorer::with_config(ScorerConfig {
            max_tracked_processes: 2,
            ..ScorerConfig::default()
        });
        scorer.record_for_pid(1, Signal::EntropySpike, 0);
        scorer.record_for_pid(2, Signal::EntropySpike, 100);
        // Far outside the 10 s window: both old entries are stale, so the overflow is
        // absorbed by the purge instead of by evicting a live window.
        scorer.record_for_pid(3, Signal::EntropySpike, 60_000);
        assert_eq!(scorer.tracked_processes(), 1);
        assert!(scorer.snapshot(3, 60_000).is_some());
    }

    #[test]
    fn the_default_cap_does_not_change_scoring() {
        assert_eq!(
            ScorerConfig::default().max_tracked_processes,
            MAX_TRACKED_PROCESSES
        );
        let mut scorer = BehavioralScorer::new();
        let snapshot = scorer.record_for_pid(7, Signal::CanaryModify, 1_000);
        assert_eq!(snapshot.score, 100);
        assert_eq!(snapshot.severity, Severity::Critical);
    }

    #[test]
    fn custom_config_changes_classification() {
        let scorer = BehavioralScorer::with_config(ScorerConfig {
            window_ms: 1_000,
            critical_threshold: 40,
            suspicious_threshold: 20,
            max_events_per_process: 8,
            max_tracked_processes: MAX_TRACKED_PROCESSES,
        });
        assert_eq!(scorer.config().max_events_per_process, 8);
        assert_eq!(Severity::from_score(50), Severity::Normal);
    }

    #[test]
    fn a_backwards_clock_step_does_not_hold_the_window_open() {
        // The clock is the wall clock, and it can be set back by an hour (a time-service
        // correction, a VM snapshot, a dead RTC battery). `saturating_sub` would then read the
        // event as "just now" forever, and the process would stay Critical for an hour.
        let mut scorer = BehavioralScorer::new();
        scorer.record_for_pid(7, Signal::CanaryModify, 3_600_000);
        assert_eq!(scorer.score(7, 3_600_000), 100);

        let rewind = scorer.take_clock_rewind();
        assert!(rewind.is_none(), "nothing to report before a step");

        // One hour back: the event lies in the future of the new timeline and is dropped.
        assert_eq!(scorer.purge_expired(3_000_000), 1, "the entry is released");
        assert_eq!(scorer.tracked_processes(), 0);
        assert_eq!(scorer.score(7, 3_000_000), 0);
        assert_eq!(scorer.clock_rewinds(), 1);
        assert_eq!(scorer.dropped_on_rewind(), 1);
        let rewind = scorer.take_clock_rewind().expect("the step is reported");
        assert_eq!(rewind.at_ms, 3_000_000);
        assert_eq!(rewind.dropped, 1);
        assert_eq!(rewind.rewinds, 1);
        assert!(scorer.take_clock_rewind().is_none(), "said once");
    }

    #[test]
    fn the_first_event_after_a_step_back_scores_alone() {
        let mut scorer = BehavioralScorer::new();
        scorer.record_for_pid(7, Signal::CanaryModify, 3_600_000);
        // The next event arrives on the new timeline: it must count 45, not 145 (which would
        // freeze a process that only wrote one high-entropy file).
        let snapshot = scorer.record_for_pid(7, Signal::EntropySpike, 3_000_000);
        assert_eq!(snapshot.score, 45);
        assert_eq!(snapshot.severity, Severity::Normal);
        assert_eq!(snapshot.event_count, 1);
        assert_eq!(snapshot.oldest_event_ms, Some(3_000_000));
    }

    #[test]
    fn a_small_out_of_order_step_is_clamped_not_re_based() {
        // Two threads hand events over inside one loop; a millisecond of ordering noise must
        // not throw away a window's evidence.
        let mut scorer = BehavioralScorer::new();
        scorer.record_for_pid(11, Signal::MassModifyOrExtChange, 10_000);
        let snapshot = scorer.record_for_pid(11, Signal::EntropySpike, 9_000);
        assert_eq!(snapshot.event_count, 2, "both events are kept");
        assert_eq!(snapshot.score, 95);
        assert_eq!(scorer.clock_rewinds(), 0);
        // Clamped to the newest timestamp, so the window still closes on schedule.
        assert_eq!(snapshot.expires_at_ms, Some(20_000));
        assert_eq!(scorer.score(11, 20_000), 0);
    }

    #[test]
    fn a_forward_jump_expires_everything_immediately() {
        let mut scorer = BehavioralScorer::new();
        scorer.record_for_pid(5, Signal::CanaryModify, 1_000);
        assert_eq!(scorer.purge_expired(100_000_000), 1);
        assert_eq!(scorer.tracked_processes(), 0);
        assert_eq!(scorer.clock_rewinds(), 0, "a step forward is not a rewind");
        assert!(scorer.take_clock_rewind().is_none());
    }
}
