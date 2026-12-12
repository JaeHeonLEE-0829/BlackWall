//! Decoy self-healing: putting a decoy back when a *legitimate* tool removed it.
//!
//! ## The situation
//!
//! The four canary files are ordinary documents in the user's folders. That is what makes
//! them work, and it is also what makes other software treat them as ordinary documents:
//! Defender quarantines one that matched a signature, OneDrive replaces one during a sync,
//! the Disk Cleanup wizard deletes one from a temp-ish folder, the user empties a folder by
//! hand. When that happens the folder is left without a decoy, and the next ransomware
//! process to walk into it sees nothing worth tripping over.
//!
//! Re-deploying at start-up (`canary_deploy`) is not enough: a service that runs for a month
//! needs to notice the loss while it runs.
//!
//! ## The three rules that make healing safe
//!
//! 1. **Healing is not detection.** The service writes the decoy itself, so the write must
//!    never be scored: [`SelfWriteWindow`] tells the watcher "this change is mine" and the
//!    watcher drops the event and re-baselines instead of blaming a PID. Without that, the
//!    heal would freeze whichever process happened to be writing nearby (KH-078).
//! 2. **A heal is bounded.** A folder where decoys keep disappearing is a folder being
//!    cleaned by a tool; re-creating them in a tight loop would be a write storm on the
//!    user's disk. The guard allows a few heals, then stops and says so, so the doctor and
//!    the log show a `decoy_thrashing` warning rather than silence.
//! 3. **A heal is reported.** Every re-created path is logged with the reason, and the
//!    dashboard's `data-dir` check keeps reporting how many decoys are intact.

use std::path::{Path, PathBuf};
use std::time::Duration;

use blackwall_core::canary;

use crate::canary_deploy;

/// A decoy must have been gone for at least this long before it is re-created, so a tool that
/// deletes and immediately re-creates its own file does not earn a second copy.
pub const HEAL_MIN_INTERVAL_MS: u64 = 30_000;
/// Healing per directory per hour before the guard calls the folder "thrashing".
pub const HEALS_PER_HOUR: u32 = 12;
/// How long a self-write suppresses a watcher event for the same path.
pub const SELF_WRITE_TTL_MS: u64 = 5_000;

/// What the guard decided about one directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealReport {
    /// Directory inspected.
    pub directory: PathBuf,
    /// Decoys that were missing and were written again.
    pub healed: Vec<PathBuf>,
    /// Decoys that were missing and were *not* written again, with the reason.
    pub withheld: Vec<PathBuf>,
    /// Why nothing was healed (`thrashing`, `too_soon`, `no_canary_rule`).
    pub reason: Option<&'static str>,
    /// Write errors (the pass continues with the other decoys).
    pub errors: Vec<String>,
}

impl HealReport {
    /// `true` when this report is worth a log line.
    pub fn is_interesting(&self) -> bool {
        !self.healed.is_empty() || !self.withheld.is_empty() || !self.errors.is_empty()
    }

    /// `dir=… healed=1 withheld=0 reason=- errors=0`.
    pub fn summary(&self) -> String {
        format!(
            "dir={} healed={} withheld={} reason={} errors={}",
            self.directory.display(),
            self.healed.len(),
            self.withheld.len(),
            self.reason.unwrap_or("-"),
            self.errors.len()
        )
    }
}

/// Per-directory healing budget.
#[derive(Debug, Clone)]
struct Budget {
    /// When this directory was last healed.
    last_heal_ms: Option<u64>,
    /// Heals inside the current window.
    heals: u32,
    /// Start of the current one-hour window.
    window_start_ms: u64,
}

impl Budget {
    fn new(now_ms: u64) -> Self {
        Self {
            last_heal_ms: None,
            heals: 0,
            window_start_ms: now_ms,
        }
    }

    /// Rolls the window over and reports whether another heal is allowed.
    fn allow(&mut self, now_ms: u64) -> Result<(), &'static str> {
        if now_ms.saturating_sub(self.window_start_ms)
            >= Duration::from_secs(3_600).as_millis() as u64
        {
            self.window_start_ms = now_ms;
            self.heals = 0;
        }
        if let Some(last) = self.last_heal_ms {
            if now_ms.saturating_sub(last) < HEAL_MIN_INTERVAL_MS {
                return Err("too_soon");
            }
        }
        if self.heals >= HEALS_PER_HOUR {
            return Err("thrashing");
        }
        Ok(())
    }

    fn record(&mut self, now_ms: u64) {
        self.last_heal_ms = Some(now_ms);
        self.heals = self.heals.saturating_add(1);
    }
}

/// The guard: a bounded, reported decoy re-deployer.
#[derive(Debug, Default)]
pub struct DecoyGuard {
    budgets: Vec<(PathBuf, Budget)>,
}

impl DecoyGuard {
    /// A guard with no history.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inspects one directory and re-creates the decoys that are gone.
    ///
    /// `deploy` is the writer; the default is [`canary_deploy::deploy_canaries`], and tests
    /// pass a counter so the policy can be checked without touching the disk.
    pub fn inspect<F>(&mut self, directory: &Path, now_ms: u64, mut deploy: F) -> HealReport
    where
        F: FnMut(&Path) -> canary_deploy::DeployReport,
    {
        let mut report = HealReport {
            directory: directory.to_path_buf(),
            healed: Vec::new(),
            withheld: Vec::new(),
            reason: None,
            errors: Vec::new(),
        };

        if !directory.is_dir() {
            // A protected folder that vanished (unplugged drive, renamed profile) is not
            // something to heal into existence: the user removed it on purpose.
            report.reason = Some("directory_missing");
            return report;
        }

        // A decoy path occupied by a link is not a missing decoy. Re-creating "through" the
        // link would write outside the folder the user asked us to protect, so the path is
        // withheld and named instead (hardening wave 7).
        let mut missing: Vec<PathBuf> = Vec::new();
        for path in canary_deploy::canary_paths(directory) {
            match std::fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if let Some(kind) = blackwall_core::links::link_kind_of(&meta) {
                        report
                            .errors
                            .push(blackwall_core::links::write_blocked_warning(&path, kind));
                        report.withheld.push(path);
                        report.reason.get_or_insert("decoy_path_is_link");
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => missing.push(path),
                Err(err) => {
                    report.errors.push(format!("{}: {err}", path.display()));
                }
            }
        }
        if missing.is_empty() {
            return report;
        }

        let index = match self.budgets.iter().position(|(dir, _)| dir == directory) {
            Some(index) => index,
            None => {
                self.budgets
                    .push((directory.to_path_buf(), Budget::new(now_ms)));
                self.budgets.len() - 1
            }
        };
        let budget = &mut self.budgets[index].1;

        if let Err(reason) = budget.allow(now_ms) {
            report.reason = Some(reason);
            report.withheld = missing;
            return report;
        }

        let deployed = deploy(directory);
        // `deploy_canaries` skips files that exist, so anything it reports as created is one
        // of ours; a decoy it could not write is withheld with the OS error.
        for path in &deployed.created {
            if missing.iter().any(|candidate| candidate == path) {
                report.healed.push(path.clone());
            }
        }
        for path in &missing {
            if !report.healed.iter().any(|healed| healed == path)
                && !deployed
                    .errors
                    .iter()
                    .any(|error| error.starts_with(&path.display().to_string()))
            {
                // Neither created nor failed: another process re-created it in between, which
                // is a legitimate outcome (a sync client restoring its own file).
                report.withheld.push(path.clone());
                report.reason.get_or_insert("restored_by_writer");
            }
        }
        // The deployer reports the same kind of failure for the same paths (it refuses a
        // link exactly as this pass does), so the reason is folded in instead of duplicated:
        // a log line that says the same thing twice reads like two problems.
        for error in deployed.errors {
            if !report.errors.contains(&error) {
                report.errors.push(error);
            }
        }
        if !report.healed.is_empty() {
            budget.record(now_ms);
        }
        report
    }

    /// Inspects every directory (the production call).
    pub fn inspect_all(&mut self, directories: &[PathBuf], now_ms: u64) -> Vec<HealReport> {
        directories
            .iter()
            .map(|directory| self.inspect(directory, now_ms, canary_deploy::deploy_canaries))
            .filter(HealReport::is_interesting)
            .collect()
    }

    /// Number of heals recorded for `directory` (tests and `--doctor`).
    pub fn heals_for(&self, directory: &Path) -> u32 {
        self.budgets
            .iter()
            .find(|(dir, _)| dir == directory)
            .map(|(_, budget)| budget.heals)
            .unwrap_or(0)
    }
}

/// Paths this process wrote itself, recently.
///
/// The watcher consults it before blaming a PID: a decoy the service just re-created is not
/// evidence of anything, and the I/O-delta attribution guess would otherwise name whichever
/// process happened to be writing at that moment.
#[derive(Debug, Default)]
pub struct SelfWriteWindow {
    entries: Vec<(PathBuf, u64)>,
    ttl_ms: u64,
}

impl SelfWriteWindow {
    /// A window with the production TTL.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            ttl_ms: SELF_WRITE_TTL_MS,
        }
    }

    /// A window with an explicit TTL (tests).
    pub fn with_ttl(ttl_ms: u64) -> Self {
        Self {
            entries: Vec::new(),
            ttl_ms,
        }
    }

    /// Records that this process wrote `paths` at `now_ms`.
    pub fn note(&mut self, paths: &[PathBuf], now_ms: u64) {
        for path in paths {
            self.entries.push((path.clone(), now_ms));
        }
        // Bounded: a long-running service heals a handful of files, but a pathological caller
        // must not grow this list forever.
        if self.entries.len() > 256 {
            let excess = self.entries.len() - 256;
            self.entries.drain(..excess);
        }
    }

    /// `true` when `path` was written by this process within the TTL. Expired entries for
    /// `path` are dropped as a side effect.
    pub fn covers(&mut self, path: &Path, now_ms: u64) -> bool {
        let ttl = self.ttl_ms;
        self.entries
            .retain(|(_, at)| now_ms.saturating_sub(*at) < ttl);
        self.entries.iter().any(|(candidate, _)| candidate == path)
    }

    /// Forgets everything (shutdown, tests).
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Number of live entries (tests).
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

/// The canonical decoy names, for a log line that says which file came back.
pub fn decoy_names(directory: &Path) -> Vec<String> {
    canary::default_set()
        .into_iter()
        .map(|spec| {
            directory
                .join(spec.file_name())
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_default()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_decoy_guard_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn deploy(dir: &Path) -> canary_deploy::DeployReport {
        canary_deploy::deploy_canaries(dir)
    }

    #[test]
    fn a_complete_folder_needs_no_heal() {
        let dir = temp_dir("complete");
        deploy(&dir);
        let mut guard = DecoyGuard::new();
        let report = guard.inspect(&dir, 1_000, deploy);
        assert!(report.healed.is_empty());
        assert!(!report.is_interesting(), "{report:?}");
        assert_eq!(guard.heals_for(&dir), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_decoy_deleted_by_a_cleanup_tool_comes_back_once() {
        let dir = temp_dir("deleted");
        deploy(&dir);
        let victim = dir.join("zzz_bw_canary_04.txt");
        std::fs::remove_file(&victim).expect("delete");

        let mut guard = DecoyGuard::new();
        let report = guard.inspect(&dir, 1_000, deploy);
        assert_eq!(report.healed, vec![victim.clone()]);
        assert!(victim.is_file(), "the decoy must be back on disk");
        assert_eq!(guard.heals_for(&dir), 1);

        // Immediately after a heal the file exists, so nothing else is written.
        let second = guard.inspect(&dir, 2_000, deploy);
        assert!(second.healed.is_empty(), "{second:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_tool_that_deletes_the_decoy_again_is_not_fought_every_second() {
        let dir = temp_dir("too-soon");
        deploy(&dir);
        let victim = dir.join("!00_bw_canary_01.docx");
        std::fs::remove_file(&victim).expect("delete");

        let mut guard = DecoyGuard::new();
        let first = guard.inspect(&dir, 1_000, deploy);
        assert_eq!(first.healed.len(), 1);

        // A second removal one second later is real, but healing it now would be a fight.
        std::fs::remove_file(&victim).expect("delete again");
        let second = guard.inspect(&dir, 2_000, deploy);
        assert!(second.healed.is_empty(), "{second:?}");
        assert_eq!(second.reason, Some("too_soon"));
        assert_eq!(second.withheld, vec![victim.clone()]);
        assert!(!victim.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn healing_stops_and_reports_when_a_folder_keeps_losing_decoys() {
        let dir = temp_dir("thrashing");
        deploy(&dir);
        let victim = dir.join("zzz_bw_canary_03.pdf");

        let mut guard = DecoyGuard::new();
        // Twelve heals, each a minute apart, are allowed by the hourly budget.
        let mut now = 0u64;
        for _ in 0..HEALS_PER_HOUR {
            std::fs::remove_file(&victim).ok();
            let report = guard.inspect(&dir, now, deploy);
            assert_eq!(report.healed.len(), 1, "at {now}");
            now += HEAL_MIN_INTERVAL_MS;
        }
        std::fs::remove_file(&victim).ok();
        let blocked = guard.inspect(&dir, now, deploy);
        assert!(blocked.healed.is_empty(), "{blocked:?}");
        assert_eq!(blocked.reason, Some("thrashing"));
        assert!(!victim.exists(), "a thrashing folder is left alone");

        // An hour later the budget is fresh again.
        let later = guard.inspect(&dir, now + 3_600_000, deploy);
        assert_eq!(later.healed.len(), 1, "{later:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_missing_protected_folder_is_not_re_created() {
        let dir = temp_dir("gone").join("Removed");
        let mut guard = DecoyGuard::new();
        let report = guard.inspect(&dir, 1_000, deploy);
        assert!(report.healed.is_empty());
        assert_eq!(report.reason, Some("directory_missing"));
        assert!(!dir.exists());
    }

    #[test]
    fn a_write_error_is_reported_and_the_other_decoys_are_still_tried() {
        let dir = temp_dir("errors");
        deploy(&dir);
        std::fs::remove_file(dir.join("!00_bw_canary_02.xlsx")).expect("delete");

        let mut guard = DecoyGuard::new();
        let report = guard.inspect(&dir, 1_000, |target| {
            let mut failed = canary_deploy::DeployReport {
                directory: target.to_path_buf(),
                ..canary_deploy::DeployReport::default()
            };
            failed.errors.push(format!(
                "{}: access denied",
                target.join("!00_bw_canary_02.xlsx").display()
            ));
            failed
        });
        assert!(report.healed.is_empty());
        assert_eq!(report.errors.len(), 1);
        assert!(report.errors[0].contains("access denied"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_self_write_window_suppresses_its_own_paths_only() {
        let dir = temp_dir("selfwrite");
        let healed = dir.join("zzz_bw_canary_04.txt");
        let other = dir.join("document.docx");

        let mut window = SelfWriteWindow::with_ttl(5_000);
        window.note(std::slice::from_ref(&healed), 1_000);
        assert!(window.covers(&healed, 1_500));
        assert!(!window.covers(&other, 1_500));
        // Expiry is what lets a real attack on the same path be scored later.
        assert!(!window.covers(&healed, 7_000));
        assert_eq!(window.len(), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_self_write_window_is_bounded() {
        let mut window = SelfWriteWindow::with_ttl(60_000);
        let paths: Vec<PathBuf> = (0..300)
            .map(|index| PathBuf::from(format!("/tmp/{index}.txt")))
            .collect();
        window.note(&paths, 1_000);
        assert_eq!(window.len(), 256);
        window.clear();
        assert_eq!(window.len(), 0);
    }

    #[test]
    fn inspect_all_reports_only_the_folders_that_needed_something() {
        let quiet = temp_dir("quiet");
        let noisy = temp_dir("noisy");
        deploy(&quiet);
        deploy(&noisy);
        std::fs::remove_file(noisy.join("zzz_bw_canary_03.pdf")).expect("delete");

        let mut guard = DecoyGuard::new();
        let reports = guard.inspect_all(&[quiet.clone(), noisy.clone()], 1_000);
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert_eq!(reports[0].directory, noisy);
        assert!(reports[0].summary().contains("healed=1"));
        std::fs::remove_dir_all(&quiet).ok();
        std::fs::remove_dir_all(&noisy).ok();
    }

    #[test]
    fn the_decoy_names_match_the_canonical_set() {
        let dir = Path::new(r"C:\Users\me\Documents");
        let names = decoy_names(dir);
        assert_eq!(names.len(), 4);
        assert!(names.iter().any(|name| name == "!00_bw_canary_01.docx"));
        assert!(names.iter().any(|name| name == "zzz_bw_canary_04.txt"));
        assert!(names.iter().all(|name| !name.contains('\\')));
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 7: healing never writes through a link
    // -----------------------------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn a_decoy_replaced_by_a_link_is_withheld_and_no_file_appears_outside() {
        let dir = temp_dir("link");
        let outside = temp_dir("link-outside");
        deploy(&dir);

        // The attacker (or a sync client) replaces one decoy with a link to a folder that has
        // nothing to do with this one.
        let victim = dir.join("!00_bw_canary_01.docx");
        std::fs::remove_file(&victim).expect("delete");
        let target = outside.join("planted.docx");
        std::os::unix::fs::symlink(&target, &victim).expect("symlink");

        let mut guard = DecoyGuard::new();
        let report = guard.inspect(&dir, 1_000, deploy);

        assert!(
            report.healed.is_empty(),
            "nothing was missing, so nothing should be written: {report:?}"
        );
        assert_eq!(report.withheld, vec![victim.clone()]);
        assert_eq!(report.reason, Some("decoy_path_is_link"));
        assert_eq!(report.errors.len(), 1, "{report:?}");
        assert!(report.errors[0].contains("nothing was written"));
        assert!(!target.exists(), "no file was created through the link");
        assert!(report.is_interesting(), "the guard must say this out loud");

        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_and_a_genuinely_missing_decoy_are_handled_in_one_pass() {
        let dir = temp_dir("link-and-missing");
        let outside = temp_dir("link-and-missing-outside");
        deploy(&dir);

        let linked = dir.join("!00_bw_canary_02.xlsx");
        std::fs::remove_file(&linked).expect("delete");
        std::os::unix::fs::symlink(outside.join("planted.xlsx"), &linked).expect("symlink");
        let deleted = dir.join("zzz_bw_canary_04.txt");
        std::fs::remove_file(&deleted).expect("delete");

        let mut guard = DecoyGuard::new();
        let report = guard.inspect(&dir, 1_000, deploy);

        assert_eq!(
            report.healed,
            vec![deleted.clone()],
            "the real loss is healed"
        );
        assert!(report.withheld.contains(&linked), "the link is reported");
        assert!(!outside.join("planted.xlsx").exists());
        assert!(blackwall_core::links::is_link(&linked));

        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&outside).ok();
    }
}
