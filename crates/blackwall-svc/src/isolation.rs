//! Host-isolation bookkeeping and the emergency escape hatch.
//!
//! BlackWall's WFP filters live in a **dynamic** session, so they disappear when the engine
//! handle closes — a crashed or killed service cannot leave the machine firewalled
//! (`wfp.rs`, KH-010). That covers the common failure. It does not cover the ones that hurt
//! most, and this module exists for exactly those:
//!
//! 1. **The service is alive but wedged.** A blocked thread, a debugger, a hung driver call:
//!    the handle is still open, so the host stays isolated while nothing listens on the pipe
//!    and the tray cannot lift it. The user has no internet and no button that works.
//! 2. **Two engines, one user.** A console service left running behind an installed service,
//!    an isolation started by a build from a USB stick: the filters belong to a process the
//!    user (or this build) knows nothing about.
//! 3. **The intent is invisible after a restart.** Memory said "isolated"; after the next
//!    start nothing on disk says whether the host was isolated when the previous process
//!    died. Without a record, the service cannot tell "clean" from "a leftover nobody
//!    removed".
//!
//! So isolation is written down before it is applied and erased only after it is lifted:
//! `<quarantine-root>/state/host_isolation.json`. On start-up the file is evidence that the
//! previous run died while isolated, and any BlackWall filter that exists *before* this
//! process adds one is stale by definition — it is deleted and reported as a `WARN`.
//!
//! `blackwall-svc --unisolate` is the escape hatch itself: it reads that file, removes every
//! filter in BlackWall's WFP sub-layer (enumerated, not remembered, so filters from an
//! unknown session are included), deletes the sub-layer, clears the file and reports what it
//! did in text or JSON. It needs Administrator, it never needs the service to be running,
//! and it never needs the tray.
//!
//! A live service reconciles too: while it believes the host is isolated it checks the file
//! every couple of seconds, and if the file is gone (someone ran `--unisolate`) it lifts its
//! own isolation and logs `isolation_reconciled`. That keeps the tray's status honest instead
//! of showing a red shield for filters that no longer exist.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use blackwall_core::robust;

/// Name of the isolation marker inside the state directory.
pub const STATE_FILE: &str = "host_isolation.json";
/// Schema version of the marker and of the `--unisolate` JSON document.
pub const SCHEMA_VERSION: u32 = 1;
/// Sub-directory of the quarantine root that holds service state.
pub const STATE_SUBDIR: &str = "state";

/// Where isolation state is written for a given quarantine root.
pub fn state_dir(quarantine_root: &Path) -> PathBuf {
    quarantine_root.join(STATE_SUBDIR)
}

/// What the marker says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationState {
    /// Schema version of this document.
    pub schema_version: u32,
    /// Always `true` in a file that exists; `false` is written just before deletion so a
    /// half-removed file still says what happened.
    pub active: bool,
    /// When isolation was applied (Unix epoch milliseconds).
    pub engaged_at_ms: u64,
    /// Why it was applied (`tray`, `console`, a test harness note).
    pub reason: String,
    /// Who applied it: `tray`, `startup`, `cli`.
    pub source: String,
    /// How many WFP filters the isolator believes it installed.
    pub filter_count: usize,
    /// PID of the process that holds the WFP session.
    pub service_pid: u32,
}

impl IsolationState {
    /// A marker for isolation that was just applied.
    pub fn engaged(reason: &str, source: &str, filter_count: usize, now_ms: u64) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            active: true,
            engaged_at_ms: now_ms,
            reason: reason.to_string(),
            source: source.to_string(),
            filter_count,
            service_pid: std::process::id(),
        }
    }

    /// Age of the isolation, in milliseconds, at `now_ms`.
    pub fn age_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.engaged_at_ms)
    }
}

/// Result of reading the marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkerRead {
    /// No file: the host was not isolated by a previous run.
    Missing,
    /// A readable marker.
    Active(IsolationState),
    /// A file that exists but cannot be trusted (0 bytes, truncated, newer schema). Treated
    /// as "possibly isolated", never as "clean".
    Damaged {
        /// What was wrong with it.
        detail: String,
    },
}

impl MarkerRead {
    /// `true` when a previous run may have left filters behind.
    pub fn suggests_isolation(&self) -> bool {
        !matches!(self, MarkerRead::Missing)
            && !matches!(self, MarkerRead::Active(state) if !state.active)
    }

    /// Human-readable one-liner for the log.
    pub fn describe(&self) -> String {
        match self {
            MarkerRead::Missing => "no isolation marker".to_string(),
            MarkerRead::Active(state) => format!(
                "isolation marker from pid={} source={} reason={} filters={}",
                state.service_pid, state.source, state.reason, state.filter_count
            ),
            MarkerRead::Damaged { detail } => format!("isolation marker unreadable ({detail})"),
        }
    }
}

/// The marker file, created and removed around host isolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationMarker {
    path: PathBuf,
}

impl IsolationMarker {
    /// Marker inside `<quarantine_root>/state/`.
    pub fn new(quarantine_root: &Path) -> Self {
        Self {
            path: state_dir(quarantine_root).join(STATE_FILE),
        }
    }

    /// Marker at an explicit path (tests, `--state-file`).
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    /// Path of the marker file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `true` when the file exists.
    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    /// Reads and interprets the file. Never fails: a damaged marker is a value.
    pub fn read(&self) -> MarkerRead {
        let text = match robust::read_artifact_text(&self.path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return MarkerRead::Missing,
            Err(err) => {
                return MarkerRead::Damaged {
                    detail: robust::describe_io_error(&err),
                }
            }
        };

        match robust::parse_json(&text.text) {
            Ok(value) => match serde_json::from_value::<IsolationState>(value) {
                Ok(state) if state.schema_version <= SCHEMA_VERSION => MarkerRead::Active(state),
                Ok(state) => MarkerRead::Damaged {
                    detail: format!(
                        "schema {} is newer than {}",
                        state.schema_version, SCHEMA_VERSION
                    ),
                },
                Err(err) => MarkerRead::Damaged {
                    detail: format!("unexpected document: {err}"),
                },
            },
            Err(problem) => MarkerRead::Damaged {
                detail: problem.message,
            },
        }
    }

    /// Writes the marker atomically (`tmp` → rename), so a crash never leaves half a file
    /// that a later start reads as "damaged".
    ///
    /// Hardening wave 17: the temporary belongs to this writer. The marker has two writers —
    /// the service when it isolates, and the `--unisolate` escape hatch the user runs when
    /// they are cut off — and a shared `<file>.json.tmp` let one truncate the other's body.
    pub fn write(&self, state: &IsolationState) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(state)
            .map_err(|err| std::io::Error::other(err.to_string()))?;
        blackwall_core::atomic::replace(&self.path, text.as_bytes())
    }

    /// Removes the marker. Returns `true` when a file was actually deleted.
    pub fn clear(&self) -> std::io::Result<bool> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }
}

/// What a purge of BlackWall's WFP filters achieved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeOutcome {
    /// Filter ids found in BlackWall's sub-layer.
    pub filter_ids: Vec<u64>,
    /// How many of them were deleted (0 on a dry run).
    pub removed: usize,
    /// `true` when the sub-layer itself existed.
    pub sublayer_present: bool,
    /// `true` when the sub-layer was deleted (false on a dry run).
    pub sublayer_removed: bool,
    /// Per-object failures (the rest were still removed).
    pub failures: Vec<String>,
    /// `true` when the purge was a dry run: nothing was changed.
    pub dry_run: bool,
    /// `true` when the purge stopped because the engine stopped answering.
    ///
    /// A wedged WFP engine blocks every call indefinitely. The purge is bounded ([`PURGE_BUDGET_MS`]),
    /// and when the bound is reached the report says so instead of letting `--unisolate` — the
    /// command a user runs when they are cut off from the internet — hang.
    pub budget_exceeded: bool,
    /// Milliseconds the purge spent talking to the engine.
    pub elapsed_ms: u64,
}

impl PurgeOutcome {
    /// Filters that were actually deleted.
    pub fn removed(&self) -> usize {
        if self.dry_run {
            0
        } else {
            self.removed
        }
    }
}

/// How long the emergency clean-up talks to the WFP engine before it stops trying.
///
/// Enumerating and deleting a dozen filters takes milliseconds. Twenty seconds is a budget no
/// healthy engine ever reaches, and short enough that a wedged one does not turn the escape
/// hatch into another thing the user has to reboot out of.
pub const PURGE_BUDGET_MS: u64 = 20_000;

/// Something that can remove BlackWall's WFP filters, injected so the escape hatch is
/// testable on Linux.
pub trait FilterPurger {
    /// Finds (and, unless `dry_run`, removes) every BlackWall filter.
    fn purge(&self, dry_run: bool) -> Result<PurgeOutcome, String>;
}

/// Production purger: the WFP implementation in [`crate::wfp`].
pub struct PlatformPurger;

impl FilterPurger for PlatformPurger {
    fn purge(&self, dry_run: bool) -> Result<PurgeOutcome, String> {
        crate::wfp::purge_blackwall_filters(dry_run).map_err(|err| err.to_string())
    }
}

/// The `--unisolate` report (text and JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EscapeReport {
    /// Schema version of this document.
    pub schema_version: u32,
    /// `unisolate`.
    pub command: String,
    /// `true` when the run reported instead of removing.
    pub dry_run: bool,
    /// Whether the process holds an elevated token.
    pub elevated: bool,
    /// Marker file that was inspected.
    pub marker_path: String,
    /// `true` when a marker file existed.
    pub marker_found: bool,
    /// What the marker said, or why it could not be read.
    pub marker_detail: String,
    /// Milliseconds the marker had been in place (0 when unknown).
    pub isolation_age_ms: u64,
    /// Filters found in BlackWall's sub-layer.
    pub filters_found: usize,
    /// Filters deleted.
    pub filters_removed: usize,
    /// `true` when the sub-layer existed.
    pub sublayer_present: bool,
    /// `true` when the sub-layer was deleted.
    pub sublayer_removed: bool,
    /// `true` when the marker file was removed.
    pub marker_cleared: bool,
    /// State of the Base Filtering Engine when the run started (`running`, `stopped`, …).
    ///
    /// A stopped engine is why a purge can find nothing while the host is not isolated: no
    /// filter exists anywhere, and the report must say that instead of "you need to be
    /// Administrator" (hardening wave 10).
    pub firewall_engine: String,
    /// One sentence about that state.
    pub firewall_detail: String,
    /// Milliseconds spent talking to the WFP engine (`0` when there was nothing to do).
    pub elapsed_ms: u64,
    /// `clean` (nothing left), `partial` (something could not be removed),
    /// `failed` (nothing could be attempted), `unsupported` (not Windows).
    pub status: String,
    /// Ordered narration of what happened.
    pub steps: Vec<String>,
    /// Errors, in order.
    pub errors: Vec<String>,
    /// What the user should do next, when there is something to do.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

impl EscapeReport {
    /// The JSON document printed by `--unisolate --json`.
    pub fn json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    /// `true` when the host is definitely free of BlackWall filters.
    pub fn is_clean(&self) -> bool {
        self.status == "clean" || self.status == "unsupported"
    }

    /// Process exit code: 0 clean, 1 something is still there, 3 not elevated.
    pub fn exit_code(&self) -> u8 {
        match self.status.as_str() {
            "clean" | "unsupported" => 0,
            "not_elevated" => 3,
            _ => 1,
        }
    }

    /// Human report, one line per fact.
    pub fn describe(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "[unisolate] marker={} ({})",
            self.marker_path,
            if self.marker_found {
                "found"
            } else {
                "not found"
            }
        ));
        if self.marker_found {
            lines.push(format!(
                "[unisolate]   detail={} age={}s",
                self.marker_detail,
                self.isolation_age_ms / 1000
            ));
        }
        lines.push(format!(
            "[unisolate] firewall={} ({})",
            self.firewall_engine, self.firewall_detail
        ));
        lines.push(format!(
            "[unisolate] filters found={} removed={} sublayer={}{}",
            self.filters_found,
            self.filters_removed,
            if self.sublayer_present {
                "present"
            } else {
                "absent"
            },
            if self.sublayer_removed {
                " (removed)"
            } else {
                ""
            }
        ));
        for step in &self.steps {
            lines.push(format!("[unisolate]   {step}"));
        }
        for error in &self.errors {
            lines.push(format!("[unisolate]   ERROR {error}"));
        }
        lines.push(format!(
            "[unisolate] result={} removed={} marker_cleared={}",
            self.status, self.filters_removed, self.marker_cleared
        ));
        if self.elapsed_ms > 0 {
            lines.push(format!("[unisolate] engine_ms={}", self.elapsed_ms));
        }
        if let Some(hint) = &self.remediation {
            lines.push(format!("[unisolate] hint: {hint}"));
        }
        if self.dry_run {
            lines.push("[unisolate] dry run: nothing was changed; re-run without --dry-run to lift isolation".to_string());
        } else if self.is_clean() {
            lines.push(
                "[unisolate] the host is no longer isolated by BlackWall; loopback, DHCP and the internet are unfiltered"
                    .to_string(),
            );
        }
        lines.join("\n")
    }
}

/// Runs the escape hatch and returns the report.
///
/// Order matters: the marker is read first (it says what we expected to find), the filters
/// are removed second (that is the part that restores the internet), and the marker is
/// cleared last — a crash in between leaves the marker in place, which makes the next start
/// purge again instead of assuming the host is clean.
///
/// The firewall engine state is not checked here: this entry point is the platform-independent
/// decision table, and its callers on Windows use [`run_escape_with`] with the real state.
pub fn run_escape(
    marker: &IsolationMarker,
    purger: &dyn FilterPurger,
    elevated: bool,
    dry_run: bool,
    now_ms: u64,
) -> EscapeReport {
    run_escape_with(
        marker,
        purger,
        elevated,
        dry_run,
        now_ms,
        &crate::firewall::FirewallState::NotEvaluated,
    )
}

/// [`run_escape`] with the state of the Base Filtering Engine.
///
/// Three consequences, all of them things the user has to be told plainly:
///
/// * **The engine is stopped.** No filter can be active — not BlackWall's, not Windows
///   Firewall's — so the host is not isolated *and* not protected. Enumeration is skipped
///   (it would fail with `FWP_E_SERVICE_NOT_RUNNING` and read as a permission error), the
///   marker is still cleared, and the report says what to do: start `BFE`.
/// * **The purge ran out of budget.** The engine stopped answering mid-clean-up. The report is
///   `partial` with the count that was removed, and the marker is kept so the next start tries
///   again — the same rule as any other partial cleanup.
/// * **The state is unknown.** Nothing changes: an unreadable SCM must not be turned into
///   "your isolation is gone".
#[allow(clippy::too_many_arguments)]
pub fn run_escape_with(
    marker: &IsolationMarker,
    purger: &dyn FilterPurger,
    elevated: bool,
    dry_run: bool,
    now_ms: u64,
    firewall: &crate::firewall::FirewallState,
) -> EscapeReport {
    let read = marker.read();
    let mut report = EscapeReport {
        schema_version: SCHEMA_VERSION,
        command: "unisolate".to_string(),
        dry_run,
        elevated,
        marker_path: marker.path().display().to_string(),
        marker_found: !matches!(read, MarkerRead::Missing),
        marker_detail: read.describe(),
        isolation_age_ms: match &read {
            MarkerRead::Active(state) => state.age_ms(now_ms),
            _ => 0,
        },
        filters_found: 0,
        filters_removed: 0,
        sublayer_present: false,
        sublayer_removed: false,
        marker_cleared: false,
        firewall_engine: firewall.name().to_string(),
        firewall_detail: firewall.describe(),
        elapsed_ms: 0,
        status: "failed".to_string(),
        steps: Vec::new(),
        errors: Vec::new(),
        remediation: None,
    };

    if report.marker_found {
        report.steps.push(format!("marker: {}", read.describe()));
    }
    if let MarkerRead::Damaged { .. } = read {
        report.steps.push(
            "the marker could not be trusted, so any BlackWall filter found counts as stale"
                .to_string(),
        );
    }
    report
        .steps
        .push(format!("firewall: {}", firewall.describe()));

    // A stopped filtering engine hosts no filters at all: asking it anything is a guaranteed
    // `FWP_E_SERVICE_NOT_RUNNING`, which used to be reported as "administrator required".
    // The host is not isolated — but it is also not protected, and that is the sentence.
    if firewall.nothing_can_be_filtered() {
        report.status = "clean".to_string();
        report.remediation = firewall.remediation().map(str::to_string);
        report.steps.push(
            "no WFP filter can exist while the engine is not running, so nothing had to be removed"
                .to_string(),
        );
        if !dry_run {
            match marker.clear() {
                Ok(cleared) => report.marker_cleared = cleared,
                Err(err) => {
                    report.errors.push(format!(
                        "cannot remove the marker: {}",
                        robust::describe_io_error(&err)
                    ));
                }
            }
        }
        return report;
    }

    if !elevated {
        report.status = "not_elevated".to_string();
        report.remediation = Some(
            "run this from an elevated prompt: Start-Process blackwall-svc -Verb RunAs -ArgumentList '--unisolate'"
                .to_string(),
        );
        report
            .errors
            .push("removing WFP filters needs Administrator".to_string());
        return report;
    }

    let budget_exceeded;
    match purger.purge(dry_run) {
        Ok(outcome) => {
            budget_exceeded = outcome.budget_exceeded;
            report.filters_found = outcome.filter_ids.len();
            report.filters_removed = outcome.removed();
            report.sublayer_present = outcome.sublayer_present;
            report.sublayer_removed = outcome.sublayer_removed;
            report.elapsed_ms = outcome.elapsed_ms;
            report.errors.extend(outcome.failures.iter().cloned());
            if outcome.budget_exceeded {
                report.steps.push(format!(
                    "the WFP engine stopped answering after {} ms; {}/{} filter(s) were removed before the budget ran out",
                    outcome.elapsed_ms,
                    outcome.removed(),
                    outcome.filter_ids.len()
                ));
            }
            if outcome.dry_run {
                report.steps.push(format!(
                    "dry run: {} BlackWall filter(s) would be removed",
                    outcome.filter_ids.len()
                ));
            } else if !outcome.filter_ids.is_empty() {
                report.steps.push(format!(
                    "removed {} BlackWall filter(s) from the WFP sub-layer",
                    report.filters_removed
                ));
            } else {
                report
                    .steps
                    .push("no BlackWall filter was installed".to_string());
            }
            if outcome.sublayer_removed {
                report
                    .steps
                    .push("deleted the BlackWall WFP sub-layer".to_string());
            }
        }
        Err(detail) => {
            report.errors.push(detail.clone());
            report.status = "failed".to_string();
            report.remediation = Some(remediation_for(&detail));
            if !dry_run {
                // Keep the marker: the next start must purge again.
                report.steps.push(
                    "the marker was left in place so the next start retries the cleanup"
                        .to_string(),
                );
            }
            return report;
        }
    }

    if !dry_run && !budget_exceeded {
        match marker.clear() {
            Ok(cleared) => report.marker_cleared = cleared,
            Err(err) => {
                report.errors.push(format!(
                    "cannot remove the marker: {}",
                    robust::describe_io_error(&err)
                ));
                report.remediation = Some(
                    "delete the marker file by hand; the filters are already gone".to_string(),
                );
            }
        }
    } else if budget_exceeded {
        // The engine stopped answering: filters may still be installed, so the marker stays
        // and the next start (or the next `--unisolate`) purges again.
        report.steps.push(
            "the marker was left in place: the cleanup did not finish, so the next start retries it"
                .to_string(),
        );
    }

    // Anything that failed to be removed (or a marker that could not be deleted) leaves the
    // host in a state the user must know about; everything else is "clean".
    report.status = if report.errors.is_empty() {
        "clean".to_string()
    } else {
        "partial".to_string()
    };

    if report.status == "partial" {
        report.remediation = Some(
            "some filters could not be removed while a BlackWall service holds them: stop it (sc stop BlackWall) and run --unisolate again, or reboot (the filters are session-scoped)"
                .to_string(),
        );
    }
    // A budget that ran out is a different fact from "a filter refused": the engine itself is
    // wedged, and no amount of re-running will change that before a reboot.
    if report
        .errors
        .iter()
        .any(|error| error.contains("stopped answering"))
    {
        report.remediation = Some(
            "the firewall engine is not answering, so a reboot is the reliable way to clear session-scoped filters; if it happens again, check the Base Filtering Engine service and the machine's driver health"
                .to_string(),
        );
    }
    report
}

/// Turns a WFP error into something the user can act on.
fn remediation_for(detail: &str) -> String {
    if detail.contains("0x80320003") || detail.contains("not found") {
        return "nothing to remove: the host was already isolated-free".to_string();
    }
    if detail.contains("administrator") || detail.contains("0x80070005") || detail.contains("5") {
        return "run this from an elevated prompt (Administrator)".to_string();
    }
    "run `sc stop BlackWall`, then `blackwall-svc --unisolate` again; a reboot also clears session-scoped filters"
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_iso_{}_{}_{}",
            std::process::id(),
            name,
            now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    struct FakePurger {
        outcome: Result<PurgeOutcome, String>,
    }

    impl FilterPurger for FakePurger {
        fn purge(&self, dry_run: bool) -> Result<PurgeOutcome, String> {
            self.outcome.clone().map(|mut outcome| {
                outcome.dry_run = dry_run;
                if dry_run {
                    outcome.sublayer_removed = false;
                }
                outcome
            })
        }
    }

    fn twelve_filters() -> PurgeOutcome {
        PurgeOutcome {
            filter_ids: (1..=12).collect(),
            removed: 12,
            sublayer_present: true,
            sublayer_removed: true,
            failures: Vec::new(),
            dry_run: false,
            budget_exceeded: false,
            elapsed_ms: 0,
        }
    }

    #[test]
    fn a_marker_round_trips_and_clears() {
        let root = temp_root("marker");
        let marker = IsolationMarker::new(&root);
        assert_eq!(marker.read(), MarkerRead::Missing);
        assert!(!marker.exists());

        let state = IsolationState::engaged("tray_button", "tray", 12, 1_000);
        marker.write(&state).expect("write");
        assert!(marker.exists());
        match marker.read() {
            MarkerRead::Active(read) => {
                assert_eq!(read.reason, "tray_button");
                assert_eq!(read.filter_count, 12);
                assert_eq!(read.age_ms(4_000), 3_000);
            }
            other => panic!("expected an active marker, got {other:?}"),
        }
        assert!(marker.clear().expect("clear"));
        assert_eq!(marker.read(), MarkerRead::Missing);
        assert!(!marker.clear().expect("clear twice"));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_damaged_marker_is_never_read_as_clean() {
        let root = temp_root("damaged");
        let marker = IsolationMarker::new(&root);
        std::fs::create_dir_all(marker.path().parent().expect("parent")).expect("state dir");

        for body in [
            String::new(),
            "{\"schema_version\":1,\"active\":true,\"enga".to_string(),
            "\u{feff}{ not json".to_string(),
            "{\"schema_version\":9,\"active\":true}".to_string(),
        ] {
            std::fs::write(marker.path(), body.as_bytes()).expect("seed");
            let read = marker.read();
            assert!(
                matches!(read, MarkerRead::Damaged { .. }),
                "body {body:?} gave {read:?}"
            );
            assert!(
                read.suggests_isolation(),
                "a damaged marker must be suspect"
            );
        }

        // A readable marker that says `active: false` is the one honest "clean" record.
        let mut state = IsolationState::engaged("x", "cli", 0, 1);
        state.active = false;
        marker.write(&state).expect("write");
        assert!(!marker.read().suggests_isolation());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_bom_prefixed_marker_is_still_readable() {
        let root = temp_root("bom");
        let marker = IsolationMarker::new(&root);
        std::fs::create_dir_all(marker.path().parent().expect("parent")).expect("state dir");
        let state = IsolationState::engaged("tray", "tray", 4, 10);
        let body = format!("\u{feff}{}", serde_json::to_string(&state).expect("json"));
        std::fs::write(marker.path(), body.as_bytes()).expect("seed");
        match marker.read() {
            MarkerRead::Active(read) => assert_eq!(read.filter_count, 4),
            other => panic!("a BOM is a repair, not damage: {other:?}"),
        }
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_escape_removes_filters_clears_the_marker_and_reports_clean() {
        let root = temp_root("escape");
        let marker = IsolationMarker::new(&root);
        marker
            .write(&IsolationState::engaged("tray", "tray", 12, 1_000))
            .expect("write");

        let report = run_escape(
            &marker,
            &FakePurger {
                outcome: Ok(twelve_filters()),
            },
            true,
            false,
            2_000,
        );
        assert_eq!(report.status, "clean");
        assert_eq!(report.filters_found, 12);
        assert_eq!(report.filters_removed, 12);
        assert!(report.marker_cleared);
        assert!(!marker.exists());
        assert_eq!(report.isolation_age_ms, 1_000);
        assert!(report.is_clean());
        assert_eq!(report.exit_code(), 0);
        let text = report.describe();
        assert!(text.contains("filters found=12 removed=12"), "{text}");
        assert!(text.contains("result=clean"), "{text}");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_empty_host_reports_clean_and_says_so() {
        let root = temp_root("empty");
        let marker = IsolationMarker::new(&root);
        let report = run_escape(
            &marker,
            &FakePurger {
                outcome: Ok(PurgeOutcome::default()),
            },
            true,
            false,
            5_000,
        );
        assert_eq!(report.status, "clean");
        assert!(!report.marker_found);
        assert!(report
            .steps
            .iter()
            .any(|step| step.contains("no BlackWall filter")));
        assert_eq!(report.exit_code(), 0);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_dry_run_changes_nothing() {
        let root = temp_root("dry");
        let marker = IsolationMarker::new(&root);
        marker
            .write(&IsolationState::engaged("tray", "tray", 12, 1_000))
            .expect("write");
        let report = run_escape(
            &marker,
            &FakePurger {
                outcome: Ok(twelve_filters()),
            },
            true,
            true,
            2_000,
        );
        assert!(report.dry_run);
        assert_eq!(report.filters_found, 12);
        assert_eq!(report.filters_removed, 0);
        assert!(!report.marker_cleared);
        assert!(marker.exists(), "a dry run must keep the marker");
        assert!(!report.sublayer_removed);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_unelevated_run_explains_what_to_do() {
        let root = temp_root("unelevated");
        let marker = IsolationMarker::new(&root);
        let report = run_escape(
            &marker,
            &FakePurger {
                outcome: Ok(twelve_filters()),
            },
            false,
            false,
            1_000,
        );
        assert_eq!(report.status, "not_elevated");
        assert_eq!(report.exit_code(), 3);
        assert!(report
            .remediation
            .as_deref()
            .unwrap_or_default()
            .contains("elevated"));
        assert_eq!(report.filters_removed, 0);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_failed_purge_keeps_the_marker_for_the_next_attempt() {
        let root = temp_root("failed");
        let marker = IsolationMarker::new(&root);
        marker
            .write(&IsolationState::engaged("tray", "tray", 12, 1_000))
            .expect("write");
        let report = run_escape(
            &marker,
            &FakePurger {
                outcome: Err("FwpmEngineOpen0: WFP engine open failed: 0x80070005".to_string()),
            },
            true,
            false,
            2_000,
        );
        assert_eq!(report.status, "failed");
        assert_eq!(report.exit_code(), 1);
        assert!(marker.exists(), "the marker is the retry ticket");
        assert!(report
            .remediation
            .as_deref()
            .unwrap_or_default()
            .contains("elevated"));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_partial_purge_names_the_leftovers_and_the_way_out() {
        let root = temp_root("partial");
        let marker = IsolationMarker::new(&root);
        let report = run_escape(
            &marker,
            &FakePurger {
                outcome: Ok(PurgeOutcome {
                    filter_ids: (1..=12).collect(),
                    removed: 11,
                    sublayer_present: true,
                    sublayer_removed: false,
                    failures: vec!["filter 7: access denied".to_string()],
                    dry_run: false,
                    budget_exceeded: false,
                    elapsed_ms: 0,
                }),
            },
            true,
            false,
            2_000,
        );
        assert_eq!(report.status, "partial");
        assert_eq!(report.filters_found, 12);
        assert_eq!(report.filters_removed, 11);
        assert_eq!(report.exit_code(), 1);
        assert!(report
            .remediation
            .as_deref()
            .unwrap_or_default()
            .contains("sc stop BlackWall"));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_json_document_carries_every_field_the_smoke_asserts() {
        let root = temp_root("json");
        let marker = IsolationMarker::new(&root);
        let report = run_escape(
            &marker,
            &FakePurger {
                outcome: Ok(twelve_filters()),
            },
            true,
            false,
            2_000,
        );
        let json = report.json();
        assert!(json.contains("\"schema_version\": 1"), "{json}");
        assert!(json.contains("\"command\": \"unisolate\""), "{json}");
        assert!(json.contains("\"filters_removed\": 12"), "{json}");
        assert!(json.contains("\"status\": \"clean\""), "{json}");
        assert!(json.contains("\"marker_found\": false"), "{json}");
        std::fs::remove_dir_all(&root).ok();
    }
    // -----------------------------------------------------------------------------------
    // A firewall engine that is not running / not answering (hardening wave 10)
    // -----------------------------------------------------------------------------------

    /// Records whether the purger was asked to do anything.
    struct RecordingPurger {
        calls: std::cell::Cell<usize>,
        outcome: Result<PurgeOutcome, String>,
    }

    impl FilterPurger for RecordingPurger {
        fn purge(&self, dry_run: bool) -> Result<PurgeOutcome, String> {
            self.calls.set(self.calls.get() + 1);
            self.outcome.clone().map(|mut outcome| {
                outcome.dry_run = dry_run;
                outcome
            })
        }
    }

    #[test]
    fn a_stopped_filtering_engine_is_reported_as_that_and_never_queried() {
        // The old behaviour: WFP answered FWP_E_SERVICE_NOT_RUNNING and the report told the
        // user to run as Administrator — advice that could not help. Now the state is read
        // first, the engine is not asked anything, and the sentence is the true one.
        let root = temp_root("bfe-stopped");
        let marker = IsolationMarker::new(&root);
        marker
            .write(&IsolationState::engaged("tray", "tray", 12, 1_000))
            .expect("write");

        let purger = RecordingPurger {
            calls: std::cell::Cell::new(0),
            outcome: Ok(twelve_filters()),
        };
        let report = run_escape_with(
            &marker,
            &purger,
            true,
            false,
            2_000,
            &crate::firewall::FirewallState::Stopped {
                label: "stopped".to_string(),
            },
        );

        assert_eq!(purger.calls.get(), 0, "a stopped engine is not asked");
        assert_eq!(report.status, "clean");
        assert_eq!(report.firewall_engine, "stopped");
        assert!(report.marker_cleared, "the stale marker is still cleared");
        assert!(!marker.exists());
        assert!(report
            .remediation
            .as_deref()
            .unwrap_or_default()
            .contains("net start bfe"));
        let text = report.describe();
        assert!(text.contains("firewall=stopped"), "{text}");
        assert!(text.contains("Base Filtering Engine"), "{text}");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_unknown_engine_state_still_runs_the_cleanup() {
        // Not knowing whether BFE runs must not turn into "your isolation is gone": the
        // purge still happens and the report still says what it removed.
        let root = temp_root("bfe-unknown");
        let marker = IsolationMarker::new(&root);
        let purger = RecordingPurger {
            calls: std::cell::Cell::new(0),
            outcome: Ok(twelve_filters()),
        };
        let report = run_escape_with(
            &marker,
            &purger,
            true,
            false,
            2_000,
            &crate::firewall::FirewallState::Unknown {
                detail: "the SCM did not answer".to_string(),
            },
        );
        assert_eq!(purger.calls.get(), 1);
        assert_eq!(report.status, "clean");
        assert_eq!(report.filters_removed, 12);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_cleanup_that_ran_out_of_budget_keeps_the_marker_and_says_reboot() {
        let root = temp_root("budget");
        let marker = IsolationMarker::new(&root);
        marker
            .write(&IsolationState::engaged("tray", "tray", 12, 1_000))
            .expect("write");

        let report = run_escape_with(
            &marker,
            &FakePurger {
                outcome: Ok(PurgeOutcome {
                    filter_ids: (1..=12).collect(),
                    removed: 5,
                    sublayer_present: true,
                    sublayer_removed: false,
                    failures: vec![
                        "the WFP engine stopped answering while deleting filters (5 removed of 12)"
                            .to_string(),
                    ],
                    dry_run: false,
                    budget_exceeded: true,
                    elapsed_ms: crate::isolation::PURGE_BUDGET_MS,
                }),
            },
            true,
            false,
            2_000,
            &crate::firewall::FirewallState::Running,
        );

        assert_eq!(report.status, "partial");
        assert_eq!(report.filters_removed, 5);
        assert_eq!(report.elapsed_ms, crate::isolation::PURGE_BUDGET_MS);
        assert!(
            marker.exists(),
            "the marker stays so the next start tries again"
        );
        assert!(report
            .remediation
            .as_deref()
            .unwrap_or_default()
            .contains("reboot"));
        assert!(!report.is_clean());
        assert_eq!(report.exit_code(), 1);
        std::fs::remove_dir_all(&root).ok();
    }
}
