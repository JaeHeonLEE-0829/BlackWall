//! `crash_state.json` — the one file that can tell "protection keeps dying" from "protection
//! is running", without a debugger, a log parser or the SCM.
//!
//! ## Why a separate ledger and not the log
//!
//! Everything a crash needs to be *detected* already exists: the SCM restart ladder (KH-086),
//! the log (KH-094) and the doctor's checks. None of them answers the question a user
//! actually has when the tray icon is red — **"is this a one-off, or does my defence keep
//! dying?"** The log needs a tail, a parser and an eye; the SCM failure counter can be reset
//! by a repair; and a service that crashes *before* it opens its log leaves no trace at all.
//!
//! The ledger is deliberately tiny and dumb: a start marker is written before protection
//! begins, a clean-shutdown marker when the stop sequence finishes, and a start that finds a
//! previous start with no clean marker after it counts as an unclean exit. Two unclean exits
//! inside [`CRASH_LOOP_WINDOW_MS`] with no clean shutdown between them is a **crash loop** —
//! the state in which the SCM keeps restarting a service that never gets far enough to
//! protect anything, which is exactly what a user cannot see from the notification area.
//!
//! ## Rules this module keeps
//!
//! * **The ledger never stops the service.** An unreadable, corrupt, locked or absent file is
//!   a note, never an error: a defence product that refuses to start because its own
//!   bookkeeping is damaged has turned a cosmetic problem into a lost protection (KH-060,
//!   KH-062).
//! * **A wrong timestamp is better than a wrong conclusion.** Detection only needs ordering;
//!   the window is measured against the newest start, so a clock that jumps cannot hide a
//!   loop or invent one.
//! * **Bounded.** At most [`MAX_EVENTS`] events are kept and anything older than
//!   [`HISTORY_WINDOW_MS`] is dropped, so a service that has been crash-looping for a week
//!   writes a file that is still a few hundred bytes (KH-084's rule, applied to the ledger).
//! * **One writer.** The instance lock is what makes that true: a duplicate start exits
//!   before touching the ledger (see `main.rs`), so two services never interleave writes.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// File name under the data directory.
pub const CRASH_STATE_FILE: &str = "crash_state.json";
/// Schema version of the document below.
pub const CRASH_SCHEMA_VERSION: u32 = 1;
/// How close together two unclean exits must be to count as a loop (10 minutes).
///
/// The SCM's ladder (5/15/30/60/300 s) puts four restarts inside this window, so a service
/// that fails on every start is caught by the second one, while a service killed once by a
/// power cut or by a user's Task Manager can never look like a loop.
pub const CRASH_LOOP_WINDOW_MS: u64 = 10 * 60 * 1_000;
/// Unclean exits inside the window that make a loop.
pub const CRASH_LOOP_THRESHOLD: usize = 2;
/// How many events are kept, newest last.
pub const MAX_EVENTS: usize = 32;
/// Events older than this are dropped (24 hours).
pub const HISTORY_WINDOW_MS: u64 = 24 * 60 * 60 * 1_000;
/// Largest value a lifetime counter may hold.
///
/// The counters are plain `u64`s in a file anything running as SYSTEM can rewrite. A start
/// does `unclean_total += 1`, so a file carrying `u64::MAX` used to make the service **panic
/// on start** in a debug build ("attempt to add with overflow") and silently wrap to zero in a
/// release build — the first is an outage caused by a bookkeeping file, the second a lie about
/// how many times the service died. One billion is three orders of magnitude past any real
/// life of the product, and clamping here keeps the arithmetic total.
pub const MAX_COUNTER: u64 = 1_000_000_000;
/// How far ahead of this machine's clock an event may be stamped (2 s).
///
/// Hardening wave 22, the same lesson wave 21 taught the scorer (KH-146): `now.saturating_sub(at)`
/// turns a timestamp in the *future* into "just now", so an event stamped a year ahead counts
/// as an unclean exit inside the 10-minute window **every time it is read**, forever. A clock
/// that jumped forward once (a wrong CMOS battery, a VM resumed with a stale RTC, an NTP
/// correction) then leaves the doctor reporting a crash loop that cannot end. Two seconds of
/// slack is enough for a legitimate write between two clock reads and small enough that a
/// real rewind is caught.
pub const LEDGER_CLOCK_TOLERANCE_MS: u64 = 2_000;

/// One thing that happened to the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashEventKind {
    /// The process started (before protection began).
    Start,
    /// The stop sequence finished; this run did its job and left on purpose.
    CleanExit,
    /// A start that was followed by neither a clean exit nor a new start marker it could
    /// prove: the process died (panic, `TerminateProcess`, a lost power rail, a BSOD).
    UncleanExit,
}

impl CrashEventKind {
    /// Stable lower-case name for the JSON document.
    pub const fn name(self) -> &'static str {
        match self {
            CrashEventKind::Start => "start",
            CrashEventKind::CleanExit => "clean_exit",
            CrashEventKind::UncleanExit => "unclean_exit",
        }
    }
}

/// One event, as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashEvent {
    /// When it happened (Unix epoch milliseconds).
    pub at_ms: u64,
    /// What it was.
    pub kind: CrashEventKind,
}

/// The document written to `crash_state.json`.
///
/// Every field has a serde default so a file written by an older (or newer) build still
/// yields a usable state instead of an error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashState {
    /// Schema version of this document.
    #[serde(default = "default_schema")]
    pub schema_version: u32,
    /// Recent events, oldest first.
    #[serde(default)]
    pub events: Vec<CrashEvent>,
    /// Unclean exits seen since the file was created (survives pruning).
    #[serde(default)]
    pub unclean_total: u64,
    /// Clean shutdowns since the file was created (survives pruning).
    #[serde(default)]
    pub clean_total: u64,
    /// Starts since the file was created (survives pruning).
    #[serde(default)]
    pub starts_total: u64,
    /// When a crash loop was last detected at start-up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash_loop_at_ms: Option<u64>,
    /// Start of the run that was still marked as running when this one began, i.e. the run
    /// that died. Kept so a support bundle can name the moment without the event list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_unclean_start_ms: Option<u64>,
    /// When the last clean shutdown finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_clean_shutdown_ms: Option<u64>,
}

fn default_schema() -> u32 {
    CRASH_SCHEMA_VERSION
}

/// Clears a single timestamp that stands in the future, noting it.
fn clamp_future(slot: &mut Option<u64>, horizon: u64, label: &str, notes: &mut Vec<String>) {
    if let Some(value) = *slot {
        if value > horizon {
            notes.push(format!(
                "{label}={value} is ahead of the clock by more than {} ms; it was cleared so it \
                 cannot read as \"now\"",
                LEDGER_CLOCK_TOLERANCE_MS
            ));
            *slot = None;
        }
    }
}

/// Clamps a lifetime counter to [`MAX_COUNTER`], noting it.
fn clamp_counter(counter: &mut u64, label: &str, notes: &mut Vec<String>) {
    if *counter > MAX_COUNTER {
        notes.push(format!(
            "{label}={} is past the {MAX_COUNTER} ceiling; it was clamped",
            *counter
        ));
        *counter = MAX_COUNTER;
    }
}

/// Adds one to a lifetime counter and keeps it under [`MAX_COUNTER`].
fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1).min(MAX_COUNTER);
}

impl Default for CrashState {
    fn default() -> Self {
        Self {
            schema_version: CRASH_SCHEMA_VERSION,
            events: Vec::new(),
            unclean_total: 0,
            clean_total: 0,
            starts_total: 0,
            crash_loop_at_ms: None,
            last_unclean_start_ms: None,
            last_clean_shutdown_ms: None,
        }
    }
}

impl CrashState {
    /// The newest event, if any.
    pub fn last_event(&self) -> Option<CrashEvent> {
        self.events.last().copied()
    }

    /// `true` when the last event says a run is (or was) in progress without a clean exit.
    ///
    /// Read on its own (for example by `--doctor` while the service is down), this is the
    /// trace of a run that never finished.
    pub fn ends_without_clean_shutdown(&self) -> bool {
        matches!(
            self.last_event().map(|event| event.kind),
            Some(CrashEventKind::Start) | Some(CrashEventKind::UncleanExit)
        )
    }

    /// Unclean exits within `window_ms` before `now`.
    pub fn unclean_within(&self, now_ms: u64, window_ms: u64) -> usize {
        self.events
            .iter()
            .filter(|event| {
                event.kind == CrashEventKind::UncleanExit
                    && now_ms.saturating_sub(event.at_ms) <= window_ms
            })
            .count()
    }

    /// `true` when the stored state describes a loop that has not yet been followed by a
    /// clean shutdown.
    ///
    /// A loop the service has since recovered from (it started, ran and stopped cleanly) is
    /// history, not an alarm: the check would otherwise be red forever on a machine that had
    /// one bad afternoon.
    pub fn crash_loop_active(&self) -> bool {
        match self.crash_loop_at_ms {
            None => false,
            Some(detected) => self
                .last_clean_shutdown_ms
                .is_none_or(|clean| clean < detected),
        }
    }

    /// Repairs what a damaged or hand-edited ledger can say about *time* and *counts*, and
    /// says what it repaired.
    ///
    /// Called once, right after the document is read, before anything asks a question of it.
    /// Three facts cannot be trusted from a file:
    ///
    /// * **An event in the future.** `unclean_within` measures with `saturating_sub`, so a
    ///   future stamp reads as "0 ms ago" — an unclean exit stamped a year ahead is inside the
    ///   10-minute window on every single read, and the doctor would report a crash loop that
    ///   never clears. Future events beyond the tolerance are dropped (beyond 2 s is a clock
    ///   that moved, not a write that raced the clock).
    /// * **A loop detected in the future.** Same reason, for the three single timestamps.
    /// * **A counter past [`MAX_COUNTER`].** `+= 1` on `u64::MAX` panics in a debug build and
    ///   wraps in a release build; a counter is clamped instead.
    ///
    /// Ordering is normalised too (oldest first, stable), because `last_event()` is how
    /// `ends_without_clean_shutdown` reads "the run before this one", and a clock that jumped
    /// back can leave the list out of order. Nothing here can make the ledger stop the
    /// service: it is a repair, reported in the returned notes.
    pub fn sanitize(&mut self, now_ms: u64) -> Vec<String> {
        let mut notes = Vec::new();
        let horizon = now_ms.saturating_add(LEDGER_CLOCK_TOLERANCE_MS);

        let before = self.events.len();
        self.events.retain(|event| event.at_ms <= horizon);
        let dropped = before - self.events.len();
        if dropped > 0 {
            notes.push(format!(
                "{dropped} event(s) were stamped in the future (the clock moved back); they were \
                 dropped, because a timestamp ahead of the clock reads as \"just now\" and would \
                 keep a crash loop alive forever"
            ));
        }
        self.events.sort_by_key(|event| event.at_ms);

        clamp_future(
            &mut self.crash_loop_at_ms,
            horizon,
            "crash_loop_at_ms",
            &mut notes,
        );
        clamp_future(
            &mut self.last_unclean_start_ms,
            horizon,
            "last_unclean_start_ms",
            &mut notes,
        );
        clamp_future(
            &mut self.last_clean_shutdown_ms,
            horizon,
            "last_clean_shutdown_ms",
            &mut notes,
        );

        clamp_counter(&mut self.starts_total, "starts_total", &mut notes);
        clamp_counter(&mut self.clean_total, "clean_total", &mut notes);
        clamp_counter(&mut self.unclean_total, "unclean_total", &mut notes);

        notes
    }

    /// One sentence for the doctor and the support bundle.
    pub fn describe(&self) -> String {
        let last = match self.last_event() {
            Some(event) => format!("{} at {}", event.kind.name(), event.at_ms),
            None => "none".to_string(),
        };
        format!(
            "starts={} clean_exits={} unclean_exits={} last_event={} crash_loop={}",
            self.starts_total,
            self.clean_total,
            self.unclean_total,
            last,
            self.crash_loop_active()
        )
    }
}

/// The UTF-8 byte-order mark (U+FEFF as bytes).
///
/// A ledger is a small JSON file a user *may* open in Notepad to see what happened, and
/// Notepad saves UTF-8 with a BOM by default. `serde_json` refuses a BOM at the start of a
/// document, so the file the user just looked at would be reported as corrupt without a reader
/// that strips it — since hardening wave 22 that reader is
/// [`crate::robust::read_artifact_text`], and this constant is what the test writes to prove it.
#[cfg(test)]
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// What a start or a clean shutdown learned, so the caller can log it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CrashReport {
    /// Start time of the run that died without a clean shutdown, when this start followed one.
    pub previous_unclean_start_ms: Option<u64>,
    /// `true` when this start completed a crash loop (two or more unclean exits in the
    /// window, nothing clean in between).
    pub crash_loop: bool,
    /// Unclean exits inside the window at this moment.
    pub unclean_in_window: usize,
}

/// The ledger: the document on disk plus where it lives.
#[derive(Debug, Clone)]
pub struct CrashLedger {
    path: PathBuf,
    state: CrashState,
    /// What to call the file if it has to be moved aside before the next write.
    preserve: Option<&'static str>,
    /// Where it went (set by the first [`CrashLedger::save`] after the load that decided to).
    preserved: Option<PathBuf>,
}

impl CrashLedger {
    /// Loads the ledger, **never failing**: a missing, empty, corrupt, oversized or unreadable
    /// file yields a fresh state and a note explaining what happened.
    pub fn load(path: impl Into<PathBuf>) -> (Self, Vec<String>) {
        Self::load_at(path, now_ms())
    }

    /// [`CrashLedger::load`] with the clock passed in, so a test can say what "now" is.
    ///
    /// Hardening wave 22 gave this file three things the product's own writers had: a **read
    /// ceiling** (the read goes through [`crate::robust`], so a 4 GiB `crash_state.json` is
    /// refused instead of being loaded into the service's memory), a **repair of what a file
    /// cannot be trusted to say** (see [`CrashState::sanitize`]) and a **promise to keep the
    /// bytes** we could not use: the ledger is rewritten on every start, and the moment it is
    /// about to be replaced is the moment its bytes are worth the most.
    pub fn load_at(path: impl Into<PathBuf>, now_ms: u64) -> (Self, Vec<String>) {
        let path = path.into();
        let mut notes = Vec::new();
        // What to call the file if we have to move it aside before rewriting it, and why.
        let mut preserve: Option<&'static str> = None;
        let state = match crate::robust::read_artifact_text(&path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => CrashState::default(),
            Err(err) => {
                // `InvalidData` from this reader means one thing: the file is larger than the
                // ceiling and not a byte of it was read.
                if err.kind() == io::ErrorKind::InvalidData {
                    preserve = Some("oversize");
                    notes.push(format!(
                        "{}: {err}; crash history starts over and the file is kept aside, \
                         protection continues",
                        path.display()
                    ));
                } else {
                    notes.push(format!(
                        "{} could not be read ({}): crash history starts over, protection \
                         continues",
                        path.display(),
                        err.kind()
                    ));
                }
                CrashState::default()
            }
            Ok(text) => {
                if text.is_blank() {
                    notes.push(format!(
                        "{} was empty: crash history starts over",
                        path.display()
                    ));
                    CrashState::default()
                } else {
                    // A BOM from Notepad is not damage — the user is allowed to look at this
                    // file — so that one repair stays quiet; every other repair (invalid
                    // UTF-8 replaced, UTF-16 decoded) is worth saying out loud.
                    notes.extend(
                        text.notes
                            .iter()
                            .filter(|note| !note.starts_with("UTF-8 BOM"))
                            .cloned(),
                    );
                    match serde_json::from_str::<CrashState>(&text.text) {
                        Ok(mut state) => {
                            if state.schema_version > CRASH_SCHEMA_VERSION {
                                notes.push(format!(
                                    "{} was written by a newer BlackWall (schema {}): it was read \
                                     as far as this build understands",
                                    path.display(),
                                    state.schema_version
                                ));
                            }
                            state.schema_version = CRASH_SCHEMA_VERSION;
                            notes.extend(state.sanitize(now_ms));
                            state
                        }
                        Err(err) => {
                            // A damaged ledger is a fact, not a blocker. Its bytes are moved
                            // aside before the next save replaces them: a ledger that cannot be
                            // parsed may itself be the only trace of what happened.
                            preserve = Some("corrupt");
                            notes.push(format!(
                                "{} could not be parsed ({}): crash history starts over and the \
                                 file is kept aside, protection continues",
                                path.display(),
                                err
                            ));
                            CrashState::default()
                        }
                    }
                }
            }
        };
        (
            Self {
                path,
                state,
                preserve,
                preserved: None,
            },
            notes,
        )
    }

    /// Where this ledger is stored.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where the unreadable ledger was moved on the first save, if it was.
    pub fn preserved(&self) -> Option<&Path> {
        self.preserved.as_deref()
    }

    /// The state as it stands.
    pub fn state(&self) -> &CrashState {
        &self.state
    }

    /// Records a start, and decides whether the run before it died.
    ///
    /// Called **after** the instance lock is held: a duplicate start must not be able to make
    /// the running service look dead.
    pub fn begin_start(&mut self, now_ms: u64) -> CrashReport {
        let mut report = CrashReport::default();
        // The previous run left a start marker and no clean exit. Its own start time is the
        // only honest timestamp available for the death (the process could not write one).
        if self.state.ends_without_clean_shutdown() {
            if let Some(previous) = self.state.last_event() {
                let died_at = match previous.kind {
                    CrashEventKind::Start => previous.at_ms,
                    // Chain of deaths already recorded: keep the newest one's timestamp.
                    CrashEventKind::UncleanExit => previous.at_ms,
                    CrashEventKind::CleanExit => previous.at_ms,
                };
                self.state.events.push(CrashEvent {
                    at_ms: died_at,
                    kind: CrashEventKind::UncleanExit,
                });
                bump(&mut self.state.unclean_total);
                report.previous_unclean_start_ms = Some(died_at);
            }
        }

        self.state.events.push(CrashEvent {
            at_ms: now_ms,
            kind: CrashEventKind::Start,
        });
        bump(&mut self.state.starts_total);
        report.unclean_in_window = self.state.unclean_within(now_ms, CRASH_LOOP_WINDOW_MS);
        if report.unclean_in_window >= CRASH_LOOP_THRESHOLD {
            report.crash_loop = true;
            self.state.crash_loop_at_ms = Some(now_ms);
            self.state.last_unclean_start_ms = report.previous_unclean_start_ms;
        }
        self.prune(now_ms);
        report
    }

    /// Records that this run stopped on purpose, in the published order.
    pub fn mark_clean(&mut self, now_ms: u64) {
        self.state.events.push(CrashEvent {
            at_ms: now_ms,
            kind: CrashEventKind::CleanExit,
        });
        bump(&mut self.state.clean_total);
        self.state.last_clean_shutdown_ms = Some(now_ms);
        // The loop alarm belongs to the run that detected it; a run that then stopped
        // cleanly has proven the service can live, so the alarm is history.
        self.state.crash_loop_at_ms = None;
        self.prune(now_ms);
    }

    /// `true` when the stored state describes an unresolved loop.
    pub fn crash_loop_active(&self) -> bool {
        self.state.crash_loop_active()
    }

    /// Writes the ledger atomically (`tmp` → rename) and returns the I/O error, if any.
    ///
    /// A failure is the caller's to log: the service keeps running either way.
    ///
    /// Hardening wave 17: the temporary is this writer's own
    /// ([`blackwall_core::atomic::replace_durable`]) and the body is flushed before the
    /// rename, because this file's whole purpose is to survive the crash that produces it —
    /// and because `--doctor` writes the same ledger when it clears a resolved loop.
    ///
    /// Hardening wave 22: when the load could not use the file that was there, the first save
    /// moves it aside (`crash_state.json.oversize-<stamp>` / `.corrupt-<stamp>`) before writing
    /// — once, best effort. The fresh document is written either way: a rename that fails must
    /// not stop the bookkeeping that turns "not running" into "died on its own".
    pub fn save(&mut self) -> io::Result<()> {
        if let Some(kind) = self.preserve.take() {
            self.preserved = crate::robust::preserve_aside(&self.path, kind);
        }
        let text = serde_json::to_vec_pretty(&self.state)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        crate::atomic::replace_durable(&self.path, &text)
    }

    /// Drops events outside the history window and beyond [`MAX_EVENTS`].
    fn prune(&mut self, now_ms: u64) {
        self.state
            .events
            .retain(|event| now_ms.saturating_sub(event.at_ms) <= HISTORY_WINDOW_MS);
        if self.state.events.len() > MAX_EVENTS {
            let excess = self.state.events.len() - MAX_EVENTS;
            self.state.events.drain(0..excess);
        }
    }
}

/// The ledger path for a data directory.
pub fn path_in(data_dir: &Path) -> PathBuf {
    data_dir.join(CRASH_STATE_FILE)
}

/// Wall-clock milliseconds (the ledger's clock).
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_core_crash_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir.join(CRASH_STATE_FILE)
    }

    #[test]
    fn a_fresh_ledger_starts_without_history_and_is_not_a_loop() {
        let path = temp_path("fresh");
        let (mut ledger, notes) = CrashLedger::load(&path);
        assert!(notes.is_empty(), "{notes:?}");
        assert!(ledger.state().events.is_empty());
        assert!(!ledger.crash_loop_active());

        let report = ledger.begin_start(1_000);
        assert_eq!(report.previous_unclean_start_ms, None);
        assert!(!report.crash_loop);
        assert_eq!(ledger.state().events.len(), 1);
        assert_eq!(
            ledger.state().last_event().map(|e| e.kind),
            Some(CrashEventKind::Start)
        );
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn one_restart_after_a_death_is_not_a_loop_but_two_are() {
        let path = temp_path("loop");
        let (mut ledger, _) = CrashLedger::load(&path);
        ledger.begin_start(1_000);
        ledger.save().expect("save");

        // The process dies (nothing is written), and the SCM restarts it 5 s later.
        let (mut ledger, notes) = CrashLedger::load(&path);
        assert!(notes.is_empty());
        let second = ledger.begin_start(6_000);
        assert_eq!(second.previous_unclean_start_ms, Some(1_000));
        assert_eq!(second.unclean_in_window, 1);
        assert!(!second.crash_loop, "one death is an incident, not a loop");

        // It dies again 5 s later: now the SCM is restarting a service that never lives.
        ledger.save().expect("save");
        let (mut ledger, _) = CrashLedger::load(&path);
        let third = ledger.begin_start(11_000);
        assert_eq!(third.previous_unclean_start_ms, Some(6_000));
        assert_eq!(third.unclean_in_window, 2);
        assert!(third.crash_loop, "two deaths inside the window is a loop");
        assert!(ledger.crash_loop_active());
        assert_eq!(ledger.state().crash_loop_at_ms, Some(11_000));
        assert_eq!(ledger.state().unclean_total, 2);
        assert!(ledger.state().describe().contains("crash_loop=true"));
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_clean_shutdown_clears_the_alarm_and_prevents_a_false_loop() {
        let path = temp_path("clean");
        let (mut ledger, _) = CrashLedger::load(&path);
        ledger.begin_start(1_000);
        ledger.mark_clean(2_000);
        ledger.save().expect("save");

        let (mut ledger, _) = CrashLedger::load(&path);
        assert!(!ledger.state().ends_without_clean_shutdown());
        let report = ledger.begin_start(3_000);
        assert_eq!(
            report.previous_unclean_start_ms, None,
            "that run exited cleanly"
        );
        assert!(!report.crash_loop);

        // A clean exit after a detected loop retires the alarm: the service has proven it can
        // run and stop, so the old loop is history (not a permanent red doctor).
        ledger.begin_start(4_000);
        let looped = {
            let mut state = ledger.state().clone();
            state.crash_loop_at_ms = Some(4_500);
            state.last_clean_shutdown_ms = None;
            state
        };
        assert!(looped.crash_loop_active());
        ledger.mark_clean(5_000);
        assert!(!ledger.crash_loop_active());
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn deaths_outside_the_window_do_not_make_a_loop() {
        let path = temp_path("window");
        let (mut ledger, _) = CrashLedger::load(&path);
        ledger.begin_start(1_000);
        ledger.save().expect("save");
        // Restarted an hour later: a power cut, a BSOD, a user killing it — not a loop.
        let (mut ledger, _) = CrashLedger::load(&path);
        let report = ledger.begin_start(1_000 + CRASH_LOOP_WINDOW_MS + 60_000);
        assert_eq!(report.previous_unclean_start_ms, Some(1_000));
        assert_eq!(report.unclean_in_window, 0);
        assert!(!report.crash_loop);
        // The death is still counted: "3 unclean exits in 24 h" is worth saying even when it
        // is not a loop.
        assert_eq!(ledger.state().unclean_total, 1);
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn the_document_round_trips_and_says_its_schema_version() {
        let path = temp_path("roundtrip");
        let (mut ledger, _) = CrashLedger::load(&path);
        ledger.begin_start(1_000);
        ledger.mark_clean(2_000);
        ledger.begin_start(3_000);
        ledger.save().expect("save");

        let text = fs::read_to_string(&path).expect("read");
        let json: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(json["schema_version"], CRASH_SCHEMA_VERSION);
        assert_eq!(json["starts_total"], 2);
        assert_eq!(json["clean_total"], 1);
        let kinds: Vec<&str> = json["events"]
            .as_array()
            .expect("events")
            .iter()
            .map(|event| event["kind"].as_str().expect("kind"))
            .collect();
        assert_eq!(kinds, ["start", "clean_exit", "start"]);

        let (reloaded, notes) = CrashLedger::load(&path);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(reloaded.state(), ledger.state());
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_corrupt_or_newer_file_is_read_and_never_blocks_the_service() {
        let path = temp_path("corrupt");
        fs::write(&path, b"{ half a document").expect("write");
        let (mut ledger, notes) = CrashLedger::load(&path);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("could not be parsed"));
        // The ledger still works, and the next save replaces the damaged file.
        assert!(!ledger.begin_start(1_000).crash_loop);
        ledger.mark_clean(2_000);
        ledger.save().expect("save");
        let (reloaded, notes) = CrashLedger::load(&path);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(reloaded.state().clean_total, 1);

        // A missing schema and a newer one are both readable.
        fs::write(&path, br#"{"clean_total": 4}"#).expect("write");
        let (ledger, notes) = CrashLedger::load(&path);
        assert!(notes.is_empty());
        assert_eq!(ledger.state().clean_total, 4);
        assert_eq!(ledger.state().schema_version, CRASH_SCHEMA_VERSION);

        fs::write(
            &path,
            format!(
                r#"{{"schema_version": {}, "starts_total": 2}}"#,
                CRASH_SCHEMA_VERSION + 1
            ),
        )
        .expect("write");
        let (ledger, notes) = CrashLedger::load(&path);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("newer BlackWall"));
        assert_eq!(ledger.state().starts_total, 2);
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn an_empty_and_a_missing_file_are_the_same_answer() {
        let path = temp_path("empty");
        let (_, notes) = CrashLedger::load(&path);
        assert!(notes.is_empty(), "missing is normal on a first run");

        fs::write(&path, b"").expect("write");
        let (ledger, notes) = CrashLedger::load(&path);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("was empty"));
        assert_eq!(*ledger.state(), CrashState::default());
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_week_of_restarts_stays_a_small_bounded_file() {
        let path = temp_path("bounded");
        let (mut ledger, _) = CrashLedger::load(&path);
        // 200 restarts, one every 5 s: a week of a service that never lives.
        for step in 0..200u64 {
            ledger.begin_start(1_000 + step * 5_000);
            ledger.save().expect("save");
        }
        assert!(
            ledger.state().events.len() <= MAX_EVENTS,
            "{} events",
            ledger.state().events.len()
        );
        assert!(ledger.crash_loop_active());
        let bytes = fs::metadata(&path).expect("metadata").len();
        assert!(bytes < 8 * 1024, "the ledger is {bytes} bytes");
        // The totals are what a support engineer needs and they survive pruning.
        assert_eq!(ledger.state().starts_total, 200);
        assert_eq!(ledger.state().unclean_total, 199);
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_byte_order_mark_from_notepad_is_not_a_corrupt_file() {
        let path = temp_path("bom");
        let body = br#"{"schema_version": 1, "starts_total": 9, "clean_total": 8}"#;
        let mut bytes = UTF8_BOM.to_vec();
        bytes.extend_from_slice(body);
        fs::write(&path, &bytes).expect("write");
        let (ledger, notes) = CrashLedger::load(&path);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(ledger.state().starts_total, 9);
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn the_path_helper_matches_the_constant() {
        let path = path_in(Path::new("/data"));
        assert!(path.ends_with(CRASH_STATE_FILE));
        assert_eq!(path, Path::new("/data").join(CRASH_STATE_FILE));
    }

    // ---------------------------------------------------------- hardening wave 22

    #[test]
    fn a_counter_past_the_ceiling_is_clamped_and_cannot_panic_a_start() {
        // A ledger anything running as SYSTEM can rewrite. Before wave 22 `unclean_total += 1`
        // on this file panicked the service in a debug build and wrapped to 0 in a release
        // build — one is an outage caused by bookkeeping, the other a lie about how often the
        // service died (KH-060: bookkeeping never stops protection).
        let path = temp_path("counter_ceiling");
        let body = format!(
            r#"{{"schema_version":1,"starts_total":{max},"clean_total":{max},"unclean_total":{max},"events":[{{"at_ms":1000,"kind":"start"}}]}}"#,
            max = u64::MAX
        );
        fs::write(&path, body).expect("write");

        let (mut ledger, notes) = CrashLedger::load_at(&path, 5_000);
        assert!(
            notes.iter().any(|note| note.contains("clamped")),
            "the repair is said out loud: {notes:?}"
        );
        assert_eq!(ledger.state().starts_total, MAX_COUNTER);
        assert_eq!(ledger.state().clean_total, MAX_COUNTER);
        assert_eq!(ledger.state().unclean_total, MAX_COUNTER);

        // The start that used to overflow panics nothing and stays at the ceiling.
        ledger.begin_start(6_000);
        assert_eq!(ledger.state().starts_total, MAX_COUNTER);
        ledger.mark_clean(7_000);
        assert_eq!(ledger.state().clean_total, MAX_COUNTER);
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn an_event_stamped_in_the_future_cannot_keep_a_loop_alive() {
        // `unclean_within` measures with `saturating_sub`, so a future stamp reads as "0 ms
        // ago": one unclean exit written a year ahead sat inside every 10-minute window
        // forever and the doctor's crash-loop check could never clear (KH-146's lesson, in the
        // second file that measures time).
        let now = 1_700_000_000_000u64;
        let year = 365 * 24 * 60 * 60 * 1_000u64;
        let path = temp_path("future_event");
        let body = format!(
            r#"{{"schema_version":1,"starts_total":3,"unclean_total":2,"events":[
                 {{"at_ms":{past},"kind":"start"}},
                 {{"at_ms":{future},"kind":"unclean_exit"}}]}}"#,
            past = now - 2 * 60 * 60 * 1_000,
            future = now + year
        );
        fs::write(&path, body).expect("write");

        let (mut ledger, notes) = CrashLedger::load_at(&path, now);
        assert!(
            notes.iter().any(|note| note.contains("future")),
            "the dropped stamp is named: {notes:?}"
        );
        assert_eq!(
            ledger.state().events.len(),
            1,
            "only the event from the future is gone"
        );
        assert_eq!(
            ledger.state().unclean_within(now, CRASH_LOOP_WINDOW_MS),
            0,
            "a death stamped a year ahead is not a death that just happened"
        );

        // The next start therefore sees the run from two hours ago (outside the window), not a
        // death at this instant: no phantom loop. Left unsanitised the same file made this
        // start a crash loop — the future stamp counted as "0 ms ago" and the start chained a
        // second death on top of it.
        let report = ledger.begin_start(now + 5_000);
        assert_eq!(report.unclean_in_window, 0);
        assert!(!report.crash_loop);
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_loop_detected_in_the_future_is_cleared_not_carried() {
        let now = 1_700_000_000_000u64;
        let path = temp_path("future_loop");
        let body = format!(
            r#"{{"schema_version":1,"crash_loop_at_ms":{},"last_clean_shutdown_ms":{}}}"#,
            now + 10 * 365 * 24 * 60 * 60 * 1_000u64,
            now
        );
        fs::write(&path, body).expect("write");

        let (ledger, notes) = CrashLedger::load_at(&path, now);
        assert!(!ledger.crash_loop_active(), "the alarm was cleared");
        assert_eq!(ledger.state().crash_loop_at_ms, None);
        assert!(
            notes.iter().any(|note| note.contains("crash_loop_at_ms")),
            "and the reason is in the notes: {notes:?}"
        );
        // A stamp inside the tolerance is a write that raced the clock, not a rewind.
        fs::write(
            &path,
            format!(
                r#"{{"schema_version":1,"crash_loop_at_ms":{}}}"#,
                now + LEDGER_CLOCK_TOLERANCE_MS - 1
            ),
        )
        .expect("write");
        let (ledger, notes) = CrashLedger::load_at(&path, now);
        assert!(ledger.crash_loop_active(), "the last second is normal");
        assert!(notes.is_empty(), "{notes:?}");
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn an_oversized_ledger_is_refused_and_kept_beside_the_new_one() {
        // Before wave 22 this read was `fs::read`, whole. A four gibibyte `crash_state.json`
        // would have been loaded into the service at start-up — the one process that is
        // supposed to stay under 25 MB while it protects the machine.
        let path = temp_path("oversize");
        let file = fs::File::create(&path).expect("create");
        file.set_len(crate::robust::MAX_ARTIFACT_BYTES + 1)
            .expect("grow");
        drop(file);

        let (mut ledger, notes) = CrashLedger::load_at(&path, 5_000);
        assert!(
            notes.iter().any(|note| note.contains("larger than")),
            "the size is named: {notes:?}"
        );
        assert!(*ledger.state() == CrashState::default());
        assert_eq!(ledger.preserved(), None, "nothing moved until we rewrite");

        ledger.begin_start(5_000);
        ledger.save().expect("save");
        let kept = ledger.preserved().expect("kept aside").to_path_buf();
        assert!(
            kept.file_name()
                .expect("name")
                .to_string_lossy()
                .starts_with("crash_state.json.oversize-"),
            "{}",
            kept.display()
        );
        assert_eq!(
            fs::metadata(&kept).expect("metadata").len(),
            crate::robust::MAX_ARTIFACT_BYTES + 1,
            "not one byte of it is lost"
        );
        // And the service has a real ledger again.
        assert!(path.is_file());
        assert_eq!(ledger.state().starts_total, 1);

        // The second save does not move anything else.
        ledger.mark_clean(9_000);
        ledger.save().expect("save");
        assert_eq!(ledger.preserved(), Some(kept.as_path()));
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }

    #[test]
    fn a_corrupt_ledger_is_kept_beside_the_new_one() {
        let path = temp_path("corrupt_kept");
        fs::write(&path, b"{ this was a ledger once").expect("write");
        let (mut ledger, notes) = CrashLedger::load_at(&path, 5_000);
        assert!(notes
            .iter()
            .any(|note| note.contains("could not be parsed")));
        assert!(notes.iter().any(|note| note.contains("kept aside")));

        ledger.begin_start(5_000);
        ledger.save().expect("save");
        let kept = ledger.preserved().expect("kept aside").to_path_buf();
        assert!(
            kept.file_name()
                .expect("name")
                .to_string_lossy()
                .starts_with("crash_state.json.corrupt-"),
            "{}",
            kept.display()
        );
        assert_eq!(fs::read(&kept).expect("read"), b"{ this was a ledger once");
        fs::remove_dir_all(path.parent().expect("parent")).ok();
    }
}
