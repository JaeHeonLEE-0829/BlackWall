//! What the tray does when the Windows shell restarts.
//!
//! `explorer.exe` restarts more often than people think: after an update, after a crash, when
//! the user kills it because the taskbar froze, on some machines at every logon. When it does,
//! **every notification-area icon in the session is erased**. The shell then broadcasts the
//! registered `TaskbarCreated` message to every top-level window so applications can put
//! their icons back.
//!
//! Two icons in BlackWall have to come back, and they fail differently:
//!
//! | icon | owner | what happens on a shell restart |
//! | :--- | :--- | :--- |
//! | the shield | `tray-icon` 0.19 | re-added by the crate itself (it handles `TaskbarCreated`), **if** the message reaches a window it owns and the loop is pumping |
//! | the balloon icon | [`crate::notify`] | **lost** until now: its window was a message-only window (`HWND_MESSAGE`), and a broadcast never reaches one |
//!
//! The second one is the reason this module exists. A lost balloon icon does not look like a
//! failure — `Shell_NotifyIconW(NIM_MODIFY, …)` simply returns `FALSE` — so the first thing the
//! user would notice is that BlackWall stopped telling them a process was frozen. The fix has
//! two halves:
//!
//! 1. **Listen**: the balloon window is now a hidden *top-level* window (never shown, tool
//!    window, no activation), which is what a broadcast reaches. The window procedure only
//!    counts the message — it does no shell calls, because a procedure that calls back into
//!    the shell can re-enter itself.
//! 2. **Repair, and keep repairing**: `NIM_MODIFY` failing is treated as evidence that the
//!    icon is gone, so a balloon re-adds it before giving up.
//!
//! ## Why this is a state machine and not three `if`s
//!
//! A shell restart can arrive in a storm (some shells broadcast more than once per restart,
//! and a crash-looping explorer produces a stream). Re-adding on every message would hammer
//! the shell with `NIM_ADD`/`NIM_DELETE` pairs and can make the icon flicker or vanish
//! entirely. But **deferring forever is worse than flickering**: a tray with no icon is a
//! security product the user cannot see. So the rule is *throttle the work, never the intent*:
//!
//! * one re-add per [`RE_ADD_SPACING_MS`]; messages inside that window are folded into one
//!   pending re-add that happens as soon as the window ends ([`ShellRecovery::take_deferred`]),
//! * storms are counted and reported (`storm=true`) so the log and `--taskbar-selftest` can
//!   say "12 restarts in a minute" instead of looking like a healthy tray,
//! * a balloon repair has its own, slower spacing ([`HEAL_SPACING_MS`]), because a failing
//!   balloon already repeats every poll and the repair must not become the storm.
//!
//! The decision table has no Windows API in it, so it is unit tested here on Linux; the Win32
//! glue in [`crate::notify`] only registers the message, counts it, and calls these methods.

/// Minimum spacing between two icon re-adds caused by shell restarts.
pub const RE_ADD_SPACING_MS: u64 = 1_000;
/// Window in which restarts are counted as one storm.
pub const STORM_WINDOW_MS: u64 = 60_000;
/// How many restarts inside [`STORM_WINDOW_MS`] make a storm worth reporting.
pub const STORM_LIMIT: u32 = 4;
/// Minimum spacing between two balloon-icon repairs.
pub const HEAL_SPACING_MS: u64 = 5_000;

/// What the caller should do about a shell restart right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Put the icons back now.
    ReAdd,
    /// Too soon after the last re-add: one re-add is pending and due in `wait_ms`.
    Deferred {
        /// Milliseconds until the pending re-add is due.
        wait_ms: u64,
    },
}

/// Counters for the log line and the headless self-test.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// `TaskbarCreated` messages seen.
    pub restarts: u32,
    /// Icon re-adds performed because of a restart.
    pub readds: u32,
    /// Restarts folded into a pending re-add.
    pub deferred: u32,
    /// Re-adds that the shell refused.
    pub readd_failures: u32,
    /// Balloon-icon repairs attempted after `NIM_MODIFY` failed.
    pub heals: u32,
    /// Balloon repairs refused because one had just happened.
    pub heals_skipped: u32,
}

impl Stats {
    /// `restarts=3 readds=2 deferred=1 readd_failures=0 heals=1 heals_skipped=0`.
    pub fn describe(&self) -> String {
        format!(
            "restarts={} readds={} deferred={} readd_failures={} heals={} heals_skipped={}",
            self.restarts,
            self.readds,
            self.deferred,
            self.readd_failures,
            self.heals,
            self.heals_skipped
        )
    }
}

/// The shell-restart recovery state of one tray process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellRecovery {
    stats: Stats,
    /// When the last re-add was performed.
    last_readd_ms: Option<u64>,
    /// When the pending (deferred) re-add is due.
    pending_due_ms: Option<u64>,
    /// When the last balloon repair was performed.
    last_heal_ms: Option<u64>,
    /// Start of the current storm window.
    window_start_ms: Option<u64>,
    /// Restarts inside the current window.
    window_restarts: u32,
}

impl Default for ShellRecovery {
    fn default() -> Self {
        Self::new()
    }
}

impl ShellRecovery {
    /// A fresh state (the tray has just started and the shell has not restarted yet).
    ///
    /// `const` so the Win32 glue can keep one in a `static Mutex` without a lazy initialiser.
    pub const fn new() -> Self {
        Self {
            stats: Stats {
                restarts: 0,
                readds: 0,
                deferred: 0,
                readd_failures: 0,
                heals: 0,
                heals_skipped: 0,
            },
            last_readd_ms: None,
            pending_due_ms: None,
            last_heal_ms: None,
            window_start_ms: None,
            window_restarts: 0,
        }
    }

    /// Counters, for a log line or the self-test.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// `true` while the current window has seen enough restarts to be worth reporting.
    pub fn storming(&self) -> bool {
        self.window_restarts >= STORM_LIMIT
    }

    /// One `TaskbarCreated` message arrived at `now_ms`.
    pub fn on_taskbar_created(&mut self, now_ms: u64) -> Action {
        self.on_restarts(1, now_ms)
    }

    /// `count` `TaskbarCreated` messages arrived at `now_ms`.
    ///
    /// The glue counts them in the window procedure (which must not call the shell) and folds
    /// them here, so a burst of five messages is one decision and not five.
    pub fn on_restarts(&mut self, count: u32, now_ms: u64) -> Action {
        if count == 0 {
            return Action::ReAdd;
        }
        self.stats.restarts = self.stats.restarts.saturating_add(count);
        self.window_restarts = self.window_restarts.saturating_add(count);
        match self.window_start_ms {
            Some(start) if now_ms.saturating_sub(start) < STORM_WINDOW_MS => {}
            _ => {
                self.window_start_ms = Some(now_ms);
                self.window_restarts = count;
            }
        }

        match self.last_readd_ms {
            Some(last) if now_ms.saturating_sub(last) < RE_ADD_SPACING_MS => {
                let wait_ms = RE_ADD_SPACING_MS - now_ms.saturating_sub(last);
                self.stats.deferred = self.stats.deferred.saturating_add(count);
                // Earliest due time wins: a message that arrives later must not push the
                // pending re-add further out, or a steady stream would postpone it forever.
                self.pending_due_ms = Some(match self.pending_due_ms {
                    Some(due) => due.min(now_ms.saturating_add(wait_ms)),
                    None => now_ms.saturating_add(wait_ms),
                });
                Action::Deferred { wait_ms }
            }
            _ => {
                self.last_readd_ms = Some(now_ms);
                // This re-add supersedes any pending one: the icon is back, so a later
                // deferred `NIM_ADD` would only make it flicker.
                self.pending_due_ms = None;
                self.stats.readds = self.stats.readds.saturating_add(1);
                Action::ReAdd
            }
        }
    }

    /// The pending re-add is due: returns `true` once and clears it.
    ///
    /// Called by the tray loop on every iteration, so a deferred re-add actually happens
    /// 50 ms after it becomes due instead of waiting for the next shell restart.
    pub fn take_deferred(&mut self, now_ms: u64) -> bool {
        let Some(due) = self.pending_due_ms else {
            return false;
        };
        if now_ms < due {
            return false;
        }
        self.pending_due_ms = None;
        self.last_readd_ms = Some(now_ms);
        self.stats.readds = self.stats.readds.saturating_add(1);
        true
    }

    /// The shell refused an icon add: it is counted, not retried in a loop.
    ///
    /// Only the Win32 glue calls this; the host build sees it as unused.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn note_readd_failed(&mut self) {
        self.stats.readd_failures = self.stats.readd_failures.saturating_add(1);
    }

    /// A balloon `NIM_MODIFY` failed: should the icon be re-added before the retry?
    ///
    /// The spacing is what keeps a permanently broken shell from turning every 2-second poll
    /// into an `NIM_ADD`. The answer is `true` at most once per [`HEAL_SPACING_MS`].
    pub fn on_balloon_failed(&mut self, now_ms: u64) -> bool {
        match self.last_heal_ms {
            Some(last) if now_ms.saturating_sub(last) < HEAL_SPACING_MS => {
                self.stats.heals_skipped = self.stats.heals_skipped.saturating_add(1);
                false
            }
            _ => {
                self.last_heal_ms = Some(now_ms);
                self.stats.heals = self.stats.heals.saturating_add(1);
                true
            }
        }
    }

    /// `taskbar restarts=3 readds=2 deferred=1 … storm=true` — one log line.
    ///
    /// Written to the tray log by the Windows loop only; the host build sees it as unused.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn describe(&self) -> String {
        format!("{} storm={}", self.stats.describe(), self.storming())
    }
}

/// The scripted sequence `--taskbar-selftest` prints.
///
/// Deterministic on purpose: the Windows smoke test cannot restart `explorer.exe` inside a
/// job, so the decision table is exercised with fixed timestamps and the *output* is asserted
/// (`restart n=2 action=deferred`, `deferred n=1 action=re_add`, `storm=true`).
pub fn selftest_lines() -> Vec<String> {
    let mut lines = Vec::new();
    let mut recovery = ShellRecovery::new();

    // 1. The first restart: the icons go back immediately.
    let action = recovery.on_taskbar_created(10_000);
    lines.push(format!(
        "restart n=1 action={}",
        match action {
            Action::ReAdd => "re_add",
            Action::Deferred { .. } => "deferred",
        }
    ));

    // 2. A second broadcast 200 ms later belongs to the same restart: folded, not repeated.
    let action = recovery.on_taskbar_created(10_200);
    match action {
        Action::Deferred { wait_ms } => {
            lines.push(format!("restart n=2 action=deferred wait_ms={wait_ms}"))
        }
        Action::ReAdd => lines.push("restart n=2 action=re_add".to_string()),
    }

    // 3. The tray loop reaches the due time and performs the folded re-add.
    let too_early = recovery.take_deferred(10_400);
    lines.push(format!("deferred n=1 due_early={too_early}"));
    let performed = recovery.take_deferred(11_200);
    lines.push(format!(
        "deferred n=2 action={}",
        if performed { "re_add" } else { "none" }
    ));

    // 4. A storm: explorer crashing four times in twenty seconds.
    for offset in [13_000u64, 14_000, 15_000, 16_000, 17_000] {
        let _ = recovery.on_taskbar_created(offset);
    }
    lines.push(format!(
        "storm restarts={} storm={}",
        recovery.stats().restarts,
        recovery.storming()
    ));

    // 5. A balloon whose icon the shell lost: repaired once, then held by the spacing.
    let first = recovery.on_balloon_failed(20_000);
    lines.push(format!(
        "heal n=1 action={}",
        if first { "re_add_icon" } else { "skipped" }
    ));
    let second = recovery.on_balloon_failed(20_500);
    lines.push(format!(
        "heal n=2 action={}",
        if second { "re_add_icon" } else { "skipped" }
    ));
    let third = recovery.on_balloon_failed(26_000);
    lines.push(format!(
        "heal n=3 action={}",
        if third { "re_add_icon" } else { "skipped" }
    ));

    lines.push(format!("taskbar summary {}", recovery.stats().describe()));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_restart_readds_the_icons_immediately() {
        let mut recovery = ShellRecovery::new();
        assert_eq!(recovery.on_taskbar_created(1_000), Action::ReAdd);
        assert_eq!(recovery.stats().readds, 1);
        assert_eq!(recovery.stats().restarts, 1);
    }

    #[test]
    fn a_second_broadcast_inside_the_spacing_is_folded_not_repeated() {
        let mut recovery = ShellRecovery::new();
        assert_eq!(recovery.on_taskbar_created(1_000), Action::ReAdd);
        match recovery.on_taskbar_created(1_200) {
            Action::Deferred { wait_ms } => assert_eq!(wait_ms, 800),
            other => panic!("expected Deferred, got {other:?}"),
        }
        assert_eq!(recovery.stats().readds, 1, "no second NIM_ADD yet");
        assert_eq!(recovery.stats().deferred, 1);
    }

    #[test]
    fn the_deferred_readd_happens_as_soon_as_it_is_due() {
        let mut recovery = ShellRecovery::new();
        let _ = recovery.on_taskbar_created(1_000);
        let _ = recovery.on_taskbar_created(1_200);
        assert!(!recovery.take_deferred(1_799), "still inside the spacing");
        assert!(recovery.take_deferred(2_000));
        assert_eq!(recovery.stats().readds, 2);
        assert!(
            !recovery.take_deferred(2_100),
            "the pending re-add is done once"
        );
    }

    #[test]
    fn a_stream_of_restarts_never_postpones_the_readd_forever() {
        // The failure this guards against: each message pushes the due time out, and a
        // crash-looping explorer means the icon never comes back.
        let mut recovery = ShellRecovery::new();
        let _ = recovery.on_taskbar_created(1_000);
        for step in 1..10u64 {
            // 100 ms apart: every message inside the spacing, so all of them fold.
            let _ = recovery.on_restarts(1, 1_000 + step * 100);
        }
        // The earliest due time (2 000) is the one that counts, and it is still due.
        assert!(recovery.take_deferred(2_050));
        assert_eq!(recovery.stats().readds, 2);
    }

    #[test]
    fn an_immediate_readd_cancels_the_folded_one() {
        // A restart outside the spacing re-adds at once; the pending re-add from the burst
        // before it must not add a second icon a moment later.
        let mut recovery = ShellRecovery::new();
        let _ = recovery.on_taskbar_created(1_000);
        let _ = recovery.on_taskbar_created(1_200);
        assert_eq!(recovery.on_taskbar_created(2_000), Action::ReAdd);
        assert!(!recovery.take_deferred(2_100));
        assert_eq!(recovery.stats().readds, 2);
    }

    #[test]
    fn a_long_quiet_period_readds_immediately_again() {
        let mut recovery = ShellRecovery::new();
        assert_eq!(recovery.on_taskbar_created(1_000), Action::ReAdd);
        assert_eq!(recovery.on_taskbar_created(60_000), Action::ReAdd);
        assert_eq!(recovery.stats().readds, 2);
    }

    #[test]
    fn a_storm_is_counted_and_reported() {
        let mut recovery = ShellRecovery::new();
        let _ = recovery.on_restarts(STORM_LIMIT, 1_000);
        assert!(recovery.storming());
        assert!(recovery.describe().contains("storm=true"));
        // A window that has moved on is not a storm any more.
        let _ = recovery.on_taskbar_created(1_000 + STORM_WINDOW_MS + 1);
        assert!(!recovery.storming());
    }

    #[test]
    fn zero_restarts_are_not_a_restart() {
        let mut recovery = ShellRecovery::new();
        let _ = recovery.on_restarts(0, 1_000);
        assert_eq!(recovery.stats().restarts, 0);
        assert!(recovery.describe().contains("storm=false"));
    }

    #[test]
    fn a_balloon_failure_repairs_the_icon_but_not_on_every_poll() {
        let mut recovery = ShellRecovery::new();
        assert!(recovery.on_balloon_failed(10_000));
        assert!(!recovery.on_balloon_failed(10_002));
        assert!(!recovery.on_balloon_failed(14_999));
        assert!(recovery.on_balloon_failed(15_000));
        assert_eq!(recovery.stats().heals, 2);
        assert_eq!(recovery.stats().heals_skipped, 2);
    }

    #[test]
    fn a_refused_readd_is_counted_not_looped() {
        let mut recovery = ShellRecovery::new();
        let _ = recovery.on_taskbar_created(1_000);
        recovery.note_readd_failed();
        assert_eq!(recovery.stats().readd_failures, 1);
        // The next restart still tries: a refused NIM_ADD must not disable the repair.
        assert_eq!(recovery.on_taskbar_created(5_000), Action::ReAdd);
    }

    #[test]
    fn the_selftest_script_shows_every_decision() {
        let lines = selftest_lines();
        let text = lines.join("\n");
        assert!(text.contains("restart n=1 action=re_add"), "{text}");
        assert!(text.contains("restart n=2 action=deferred"), "{text}");
        assert!(text.contains("deferred n=1 due_early=false"), "{text}");
        assert!(text.contains("deferred n=2 action=re_add"), "{text}");
        assert!(text.contains("storm="), "{text}");
        assert!(text.contains("heal n=1 action=re_add_icon"), "{text}");
        assert!(text.contains("heal n=2 action=skipped"), "{text}");
        assert!(text.contains("taskbar summary restarts="), "{text}");
    }
}
