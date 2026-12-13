//! Weak evidence, kept weak: high-entropy writes and rename bursts.
//!
//! Two of the TDD behavioural signals are *cheap to observe and easy to be wrong about*:
//!
//! | signal | weight | what a normal program does that looks the same |
//! | :--- | :---: | :--- |
//! | `EntropySpike` | +45 | saving a `.zip`, `.7z`, `.gz`, `.zst`, a `.docx`, an `.mp4` |
//! | `MassModifyOrExtChange` | +50 | unpacking an archive, a sync client renaming temp files |
//!
//! Neither may freeze anything on its own: a legitimate archiver that writes one compressed
//! file must not lose its process, and a "single write" is the most common event on a PC.
//! The scorer's weights already make one occurrence harmless (45 and 50 are below the 60
//! suspicious / 100 critical thresholds), but **three** archive saves in ten seconds would
//! sum to 135 and freeze Notepad's replacement. So the count, not the weight, is what this
//! module bounds:
//!
//! * a high-entropy write to a **benign container** (`.zip`, `.7z`, `.gz`, `.zst`, documents,
//!   media) is not scored at all unless a canary was touched or a rename burst is running —
//!   and then it is scored **once per scoring window**, never once per write;
//! * a rename burst counts only renames whose **new** name is not a benign container
//!   (`report.docx` → `report.docx.locked` counts, `file.tmp` → `file.docx` does not), and
//!   the signal is recorded **once per window** when the burst reaches
//!   [`RENAME_BURST_MIN`].
//!
//! The result is a property a test can state: no amount of archive work by an unsigned
//! program reaches the critical threshold from these two signals alone (KH-091).
//!
//! The guard is deliberately platform independent and clock-injectable, so the whole table
//! runs on Linux; the caller (`blackwall-svc`) owns the monotonic clock.

use std::collections::HashMap;
use std::path::Path;

/// Length of one scoring window, matching [`crate::scorer::ScorerConfig::window_ms`].
pub const WINDOW_MS: u64 = 10_000;
/// Renames to non-container names inside one window that make a burst.
///
/// Chosen from the shape of an attack rather than a round number: a ransomware renames every
/// document it touches, so a real burst is hundreds; an archive unpacking 20 files renames
/// *to* their real names, which are filtered out before counting. Twenty is the point where
/// the old and new names of one folder can no longer be explained as a program finishing a
/// file.
pub const RENAME_BURST_MIN: u32 = 20;
/// Upper bound on tracked PIDs: a burst of process starts must not grow the guard.
pub const MAX_TRACKED_PIDS: usize = 4_096;

/// Names whose content is *expected* to be high entropy, compared lower-cased.
///
/// Kept to formats that are compressed by design. `.exe`/`.dll` are deliberately absent: a
/// packed PE written into a protected folder is worth the slow path, and a signed installer
/// is skipped by the Authenticode fast path long before this table matters.
const BENIGN_CONTAINERS: &[&str] = &[
    // archives and compressed streams
    "zip", "zipx", "7z", "rar", "cab", "arj", "lzh", "gz", "gzip", "tgz", "bz2", "tbz", "tbz2",
    "xz", "txz", "zst", "zstd", "lz4", "lzma", "lzo", "tar", "cpio", "iso", "img", "wim", "vhd",
    "vhdx", // packaging formats that are archives underneath
    "apk", "jar", "war", "ear", "whl", "nupkg", "msix", "appx", "vsix", "crx", "xpi", "deb", "rpm",
    "pkg", "dmg", // office documents (OOXML and ODF are zipped XML)
    "docx", "docm", "dotx", "xlsx", "xlsm", "xltx", "pptx", "pptm", "potx", "odt", "ods", "odp",
    "odg", "epub", "pdf", "xps", // media
    "jpg", "jpeg", "jpe", "png", "gif", "webp", "heic", "heif", "avif", "tif", "tiff", "bmp",
    "psd", "raw", "cr2", "nef", "dng", "mp3", "m4a", "aac", "flac", "ogg", "opus", "wav", "mp4",
    "m4v", "mkv", "webm", "mov", "avi", "wmv", "flv",
];

/// `true` when a write to `path` produces high entropy *by design*.
///
/// The extension is compared case-insensitively and only the last component counts:
/// `backup.tar.gz` and `BACKUP.GZ` are both benign, `report.gz.locked` is not (the ransomware
/// appends its own extension, and that is exactly the case this table must not excuse).
pub fn is_benign_container(path: &Path) -> bool {
    let Some(extension) = path.extension() else {
        return false;
    };
    let extension = extension.to_string_lossy().to_ascii_lowercase();
    BENIGN_CONTAINERS.contains(&extension.as_str())
}

/// What the guard decided about one high-entropy write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropyVerdict {
    /// Score it (once for this window) — `reason` says which evidence allowed it.
    Record {
        /// `canary_corroborated`, `rename_burst_corroborated` or `unexplained_high_entropy`.
        reason: &'static str,
    },
    /// Do not score it — `reason` is written to the score breakdown so the decision is
    /// explainable later instead of invisible.
    Suppressed {
        /// `benign_container` or `already_counted_this_window`.
        reason: &'static str,
    },
}

impl EntropyVerdict {
    /// `true` when the caller should record `Signal::EntropySpike`.
    pub const fn records(self) -> bool {
        matches!(self, Self::Record { .. })
    }

    /// Reason code, whether recorded or suppressed.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Record { reason } | Self::Suppressed { reason } => reason,
        }
    }
}

/// What the guard decided about one rename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameVerdict {
    /// The burst reached [`RENAME_BURST_MIN`] in this window for the first time: record
    /// `Signal::MassModifyOrExtChange`.
    Burst {
        /// Renames counted in this window, including this one.
        count: u32,
    },
    /// Counted, but the burst was already recorded (or has not reached the minimum).
    Counted {
        /// Renames counted in this window, including this one.
        count: u32,
    },
    /// Not counted; `reason` says why (`benign_target`, `canary_rename`, `no_pid`).
    Ignored {
        /// Why this rename is not evidence of mass modification.
        reason: &'static str,
    },
}

impl RenameVerdict {
    /// `true` when the caller should record `Signal::MassModifyOrExtChange`.
    pub const fn records(self) -> bool {
        matches!(self, Self::Burst { .. })
    }
}

/// What the guard knows about one PID, for the incident's score breakdown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WeakSignalFacts {
    /// Renames to non-container names inside the current window.
    pub suspect_renames: u32,
    /// The burst signal was recorded in this window.
    pub rename_burst_recorded: bool,
    /// A high-entropy write was scored in this window.
    pub entropy_recorded: bool,
    /// A canary was touched in this window.
    pub canary_touched: bool,
    /// Why the last high-entropy write was **not** scored, when one was refused
    /// (`benign_container` / `already_counted_this_window`).
    pub suppressed_entropy: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
struct PidWindow {
    started_ms: u64,
    suspect_renames: u32,
    burst_recorded: bool,
    entropy_recorded: bool,
    canary_touched: bool,
    suppressed_entropy: Option<&'static str>,
}

impl PidWindow {
    fn new(now_ms: u64) -> Self {
        Self {
            started_ms: now_ms,
            suspect_renames: 0,
            burst_recorded: false,
            entropy_recorded: false,
            canary_touched: false,
            suppressed_entropy: None,
        }
    }

    fn is_open(&self, now_ms: u64, window_ms: u64) -> bool {
        now_ms.saturating_sub(self.started_ms) < window_ms
    }
}

/// Per-PID window that bounds how often the weak signals may be scored.
///
/// Small on purpose: one fixed-size record per PID, no event history. A 10,000-event burst
/// costs one saturating increment per event and nothing else (KH-084's rule).
#[derive(Debug)]
pub struct WeakSignalGuard {
    pids: HashMap<u32, PidWindow>,
    window_ms: u64,
    max_pids: usize,
}

impl Default for WeakSignalGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl WeakSignalGuard {
    /// A guard with the documented window and PID cap.
    pub fn new() -> Self {
        Self::with_limits(WINDOW_MS, MAX_TRACKED_PIDS)
    }

    /// A guard with explicit limits (tests).
    pub fn with_limits(window_ms: u64, max_pids: usize) -> Self {
        Self {
            pids: HashMap::new(),
            window_ms: window_ms.max(1),
            max_pids: max_pids.max(1),
        }
    }

    /// Number of PIDs currently tracked.
    pub fn tracked_pids(&self) -> usize {
        self.pids.len()
    }

    /// Drops windows that have expired; called by the service's periodic sweep.
    pub fn prune(&mut self, now_ms: u64) {
        let window = self.window_ms;
        self.pids
            .retain(|_, pid| now_ms.saturating_sub(pid.started_ms) < window);
    }

    /// Records that `pid` touched a canary (the strongest evidence there is).
    pub fn note_canary(&mut self, pid: u32, now_ms: u64) {
        self.window_for(pid, now_ms).canary_touched = true;
    }

    /// Counts one rename if its **new** name is not a benign container.
    ///
    /// The direction matters: ransomware keeps the original stem and appends its own
    /// extension (`.locked`, `.enc`, a random one), so the target is what becomes
    /// unrecognisable. An archiver writes `payload.tmp` and renames it to `report.docx` —
    /// the target is a container, so nothing is counted.
    pub fn note_rename(
        &mut self,
        pid: Option<u32>,
        old: Option<&Path>,
        new: &Path,
        now_ms: u64,
    ) -> RenameVerdict {
        let Some(pid) = pid else {
            return RenameVerdict::Ignored { reason: "no_pid" };
        };
        if crate::canary::is_canary_path(new) || old.is_some_and(crate::canary::is_canary_path) {
            // A canary rename is already the +100 signal; counting it twice would let one
            // event look like a mass modification.
            return RenameVerdict::Ignored {
                reason: "canary_rename",
            };
        }
        if is_benign_container(new) {
            return RenameVerdict::Ignored {
                reason: "benign_target",
            };
        }

        let window = self.window_for(pid, now_ms);
        window.suspect_renames = window.suspect_renames.saturating_add(1);
        if !window.burst_recorded && window.suspect_renames >= RENAME_BURST_MIN {
            window.burst_recorded = true;
            return RenameVerdict::Burst {
                count: window.suspect_renames,
            };
        }
        RenameVerdict::Counted {
            count: window.suspect_renames,
        }
    }

    /// Claims the burst signal for a caller that observed mass modification directly.
    ///
    /// An ETW mass-modify observer already has the count, so it does not go through
    /// [`Self::note_rename`]; it still may claim the signal only once per window, which is
    /// what keeps the weight from being recorded twice inside one sliding window.
    ///
    /// Returns `true` when the signal may be scored now.
    pub fn note_direct_burst(&mut self, pid: u32, now_ms: u64) -> bool {
        let window = self.window_for(pid, now_ms);
        if window.burst_recorded {
            return false;
        }
        window.burst_recorded = true;
        window.suspect_renames = window.suspect_renames.max(RENAME_BURST_MIN);
        true
    }

    /// Decides whether one high-entropy write should be scored.
    ///
    /// `canary_hit` is the caller's knowledge that this PID touched a decoy in the window
    /// (the guard also learns it from [`Self::note_canary`]); both are accepted so a caller
    /// that knows without calling the other method cannot lose the evidence.
    pub fn judge_entropy(
        &mut self,
        pid: u32,
        path: &Path,
        canary_hit: bool,
        now_ms: u64,
    ) -> EntropyVerdict {
        let window = self.window_for(pid, now_ms);
        if canary_hit {
            window.canary_touched = true;
        }
        if window.entropy_recorded {
            window.suppressed_entropy = Some("already_counted_this_window");
            return EntropyVerdict::Suppressed {
                reason: "already_counted_this_window",
            };
        }
        if window.canary_touched {
            window.entropy_recorded = true;
            return EntropyVerdict::Record {
                reason: "canary_corroborated",
            };
        }
        if window.suspect_renames >= RENAME_BURST_MIN {
            window.entropy_recorded = true;
            return EntropyVerdict::Record {
                reason: "rename_burst_corroborated",
            };
        }
        if is_benign_container(path) {
            // The whole point: saving a `.zip` is not evidence of anything.
            window.suppressed_entropy = Some("benign_container");
            return EntropyVerdict::Suppressed {
                reason: "benign_container",
            };
        }
        window.entropy_recorded = true;
        EntropyVerdict::Record {
            reason: "unexplained_high_entropy",
        }
    }

    /// What the guard holds for `pid` right now (expired windows read as empty).
    pub fn facts(&self, pid: u32, now_ms: u64) -> WeakSignalFacts {
        match self.pids.get(&pid) {
            Some(window) if window.is_open(now_ms, self.window_ms) => WeakSignalFacts {
                suspect_renames: window.suspect_renames,
                rename_burst_recorded: window.burst_recorded,
                entropy_recorded: window.entropy_recorded,
                canary_touched: window.canary_touched,
                suppressed_entropy: window.suppressed_entropy,
            },
            _ => WeakSignalFacts::default(),
        }
    }

    fn window_for(&mut self, pid: u32, now_ms: u64) -> &mut PidWindow {
        let live = self
            .pids
            .get(&pid)
            .is_some_and(|window| window.is_open(now_ms, self.window_ms));
        if !live {
            if !self.pids.contains_key(&pid) && self.pids.len() >= self.max_pids {
                // The oldest window goes: the cap is what keeps a process-start burst from
                // growing the guard with the uptime.
                if let Some(oldest) = self
                    .pids
                    .iter()
                    .min_by_key(|(_, window)| window.started_ms)
                    .map(|(pid, _)| *pid)
                {
                    self.pids.remove(&oldest);
                }
            }
            self.pids.insert(pid, PidWindow::new(now_ms));
        }
        self.pids.get_mut(&pid).expect("window was just inserted")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(text: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(text)
    }

    #[test]
    fn the_container_table_is_about_compressed_content_not_names() {
        for name in [
            r"C:\Users\me\Documents\archive.zip",
            r"C:\Users\me\Documents\archive.7Z",
            r"C:\Users\me\Documents\backup.tar.gz",
            r"C:\Users\me\Documents\photo.Zst",
            r"C:\Users\me\Documents\report.docx",
            r"C:\Users\me\Documents\clip.mp4",
            r"C:\Users\me\Documents\book.pdf",
        ] {
            assert!(is_benign_container(&path(name)), "{name}");
        }
        for name in [
            r"C:\Users\me\Documents\report.locked",
            r"C:\Users\me\Documents\report.docx.locked",
            r"C:\Users\me\Documents\report.zip.enc",
            r"C:\Users\me\Documents\notes",
            r"C:\Users\me\Documents\setup.exe",
        ] {
            assert!(!is_benign_container(&path(name)), "{name}");
        }
    }

    #[test]
    fn a_single_zip_write_is_not_evidence() {
        let mut guard = WeakSignalGuard::new();
        for name in [
            r"C:\Users\me\Documents\archive.zip",
            r"C:\Users\me\Documents\archive.7z",
            r"C:\Users\me\Documents\archive.gz",
            r"C:\Users\me\Documents\archive.zst",
        ] {
            let verdict = guard.judge_entropy(7, &path(name), false, 1_000);
            assert!(!verdict.records(), "{name}");
            assert_eq!(verdict.reason(), "benign_container", "{name}");
        }
        let facts = guard.facts(7, 1_000);
        assert!(!facts.entropy_recorded);
    }

    #[test]
    fn an_unknown_extension_is_scored_once_per_window() {
        let mut guard = WeakSignalGuard::new();
        let first = guard.judge_entropy(7, &path(r"C:\Users\me\Documents\a.bin"), false, 1_000);
        assert!(first.records());
        assert_eq!(first.reason(), "unexplained_high_entropy");
        let second = guard.judge_entropy(7, &path(r"C:\Users\me\Documents\b.bin"), false, 1_500);
        assert!(!second.records(), "two writes must not score twice");
        assert_eq!(second.reason(), "already_counted_this_window");
        // The next window starts fresh.
        let third = guard.judge_entropy(7, &path(r"C:\Users\me\Documents\c.bin"), false, 12_000);
        assert!(third.records());
    }

    #[test]
    fn a_canary_touch_lets_even_a_container_write_score() {
        let mut guard = WeakSignalGuard::new();
        let verdict = guard.judge_entropy(7, &path(r"C:\Users\me\Documents\a.zip"), true, 1_000);
        assert!(verdict.records());
        assert_eq!(verdict.reason(), "canary_corroborated");
    }

    #[test]
    fn a_learned_canary_touch_corroborates_the_next_entropy_write() {
        let mut guard = WeakSignalGuard::new();
        guard.note_canary(7, 1_000);
        let verdict = guard.judge_entropy(7, &path(r"C:\Users\me\Documents\a.zip"), false, 1_100);
        assert!(verdict.records());
        assert_eq!(verdict.reason(), "canary_corroborated");
        assert!(guard.facts(7, 1_100).canary_touched);
    }

    #[test]
    fn a_rename_burst_is_counted_once_and_only_for_suspicious_targets() {
        let mut guard = WeakSignalGuard::new();
        let mut bursts = 0;
        for index in 0..RENAME_BURST_MIN {
            let verdict = guard.note_rename(
                Some(9),
                Some(&path(r"C:\Users\me\Documents\report.docx")),
                &path(&format!(r"C:\Users\me\Documents\doc{index}.locked")),
                1_000 + u64::from(index),
            );
            if verdict.records() {
                bursts += 1;
                assert_eq!(
                    verdict,
                    RenameVerdict::Burst {
                        count: RENAME_BURST_MIN
                    }
                );
            }
        }
        assert_eq!(bursts, 1, "one signal per window");
        assert_eq!(guard.facts(9, 1_100).suspect_renames, RENAME_BURST_MIN);
        assert!(guard.facts(9, 1_100).rename_burst_recorded);

        // More renames in the same window add nothing.
        let extra = guard.note_rename(
            Some(9),
            Some(&path(r"C:\Users\me\Documents\report.docx")),
            &path(r"C:\Users\me\Documents\report.docx.locked"),
            1_200,
        );
        assert_eq!(
            extra,
            RenameVerdict::Counted {
                count: RENAME_BURST_MIN + 1
            }
        );
        assert!(!extra.records());
    }

    #[test]
    fn a_rename_to_a_container_name_is_not_a_burst() {
        let mut guard = WeakSignalGuard::new();
        for index in 0..100u32 {
            let verdict = guard.note_rename(
                Some(9),
                Some(&path("payload.tmp")),
                &path(&format!(r"C:\Users\me\Documents\out{index}.docx")),
                1_000 + u64::from(index),
            );
            assert!(!verdict.records(), "unpacking an archive is not an attack");
            assert!(matches!(verdict, RenameVerdict::Ignored { .. }));
        }
        assert_eq!(guard.facts(9, 2_000).suspect_renames, 0);
    }

    #[test]
    fn a_canary_rename_and_an_unattributed_rename_are_ignored() {
        let mut guard = WeakSignalGuard::new();
        let canary = path(&crate::canary::default_set()[0].file_name());
        let verdict = guard.note_rename(Some(9), Some(&canary), &path("x.locked"), 1_000);
        assert_eq!(
            verdict,
            RenameVerdict::Ignored {
                reason: "canary_rename"
            }
        );
        let verdict = guard.note_rename(None, None, &path("x.locked"), 1_000);
        assert_eq!(verdict, RenameVerdict::Ignored { reason: "no_pid" });
        assert_eq!(guard.facts(9, 1_000).suspect_renames, 0);
    }

    #[test]
    fn a_burst_corroborates_an_entropy_write_on_a_container() {
        let mut guard = WeakSignalGuard::new();
        for index in 0..RENAME_BURST_MIN {
            guard.note_rename(
                Some(11),
                None,
                &path(&format!(r"C:\Users\me\Documents\f{index}.locked")),
                1_000 + u64::from(index),
            );
        }
        let verdict = guard.judge_entropy(11, &path(r"C:\Users\me\Documents\a.zip"), false, 1_100);
        assert!(verdict.records());
        assert_eq!(verdict.reason(), "rename_burst_corroborated");
    }

    #[test]
    fn the_pid_table_is_bounded_and_drops_the_oldest_window() {
        let mut guard = WeakSignalGuard::with_limits(WINDOW_MS, 8);
        for pid in 0..100u32 {
            guard.note_canary(pid, u64::from(pid));
        }
        assert_eq!(guard.tracked_pids(), 8);
        // The newest PID is still tracked, the oldest is not.
        assert!(guard.facts(99, 100).canary_touched);
        assert!(!guard.facts(0, 100).canary_touched);
    }

    #[test]
    fn pruning_expired_windows_keeps_the_live_ones() {
        let mut guard = WeakSignalGuard::new();
        guard.note_canary(1, 1_000);
        guard.note_canary(2, 30_000);
        guard.prune(30_500);
        assert_eq!(guard.tracked_pids(), 1);
        assert!(guard.facts(2, 30_500).canary_touched);
    }
}
