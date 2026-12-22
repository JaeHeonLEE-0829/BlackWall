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
    "zip",
    "zipx",
    "7z",
    "rar",
    "cab",
    "arj",
    "lzh",
    "gz",
    "gzip",
    "tgz",
    "bz2",
    "tbz",
    "tbz2",
    "xz",
    "txz",
    "zst",
    "zstd",
    "lz4",
    "lzma",
    "lzo",
    "tar",
    "cpio",
    "iso",
    "img",
    "wim",
    "vhd",
    "vhdx", // packaging formats that are archives underneath
    "apk",
    "jar",
    "war",
    "ear",
    "whl",
    "nupkg",
    "msix",
    "appx",
    "vsix",
    "crx",
    "xpi",
    "deb",
    "rpm",
    "pkg",
    "dmg", // office documents (OOXML and ODF are zipped XML)
    "docx",
    "docm",
    "dotx",
    "xlsx",
    "xlsm",
    "xltx",
    "pptx",
    "pptm",
    "potx",
    "odt",
    "ods",
    "odp",
    "odg",
    "epub",
    "pdf",
    "xps", // media
    "jpg",
    "jpeg",
    "jpe",
    "png",
    "gif",
    "webp",
    "heic",
    "heif",
    "avif",
    "tif",
    "tiff",
    "bmp",
    "psd",
    "raw",
    "cr2",
    "nef",
    "dng",
    "mp3",
    "m4a",
    "m4b",
    "aac",
    "flac",
    "ogg",
    "opus",
    "wav",
    "wma",
    "aiff",
    "mp4",
    "m4v",
    "mkv",
    "webm",
    "mov",
    "avi",
    "wmv",
    "flv",
    "ts",
    "m2ts",
    "3gp",
    "svgz",
    "jxl",
    "exr",
    "tga",
    "dds",
    // databases and columnar caches
    "db",
    "sqlite",
    "sqlite3",
    "db-wal",
    "db-shm",
    "ldb",
    "sst",
    "parquet",
    "arrow",
    "feather",
    "duckdb",
    // AI / ML weights
    "gguf",
    "safetensors",
    "onnx",
    "pt",
    "pth",
    "ckpt",
    // game and engine asset packs
    "pak",
    "vpk",
    "wad",
    "wz",
    "nx",
    "assets",
    "unity3d",
    "bundle",
    "uasset",
    "upk",
    "bsa",
    "ba2",
    // fonts, design, Korean office, installers, and browser/downloader partials
    "woff",
    "woff2",
    "ttf",
    "otf",
    "ico",
    "cur",
    "ai",
    "xcf",
    "blend",
    "fbx",
    "glb",
    "hwp",
    "hwpx",
    "msi",
    "msp",
    "crdownload",
    "part",
    "download",
];

const TEMP_EXTENSIONS: &[&str] = &[
    "tmp",
    "temp",
    "part",
    "partial",
    "crdownload",
    "download",
    "new",
    "swp",
    "swo",
    "bak",
    "orig",
];

/// `true` when `path` has a temporary/staging extension used for atomic-save writes.
pub fn is_temp_extension(path: &Path) -> bool {
    let Some(extension) = path.extension() else {
        return false;
    };
    let extension = extension.to_string_lossy().to_ascii_lowercase();
    TEMP_EXTENSIONS.contains(&extension.as_str())
}

const DEV_OR_CACHE_SEGMENTS: &[&str] = &[
    r"\.git\",
    r"\node_modules\",
    r"\.venv\",
    r"\venv\",
    r"\__pycache__\",
    r"\target\debug\",
    r"\target\release\",
    r"\.cargo\",
    r"\.rustup\",
    r"\.pytest_cache\",
    r"\.mypy_cache\",
    r"\.ruff_cache\",
    r"\.next\",
    r"\.nuxt\",
    r"\.gradle\",
    r"\.idea\",
    r"\.vscode\",
    r"\.vs\",
    r"\code cache\",
    r"\gpucache\",
    r"\shadercache\",
    r"\grshadercache\",
    r"\dxcache\",
    r"\crashpad\",
];

const DEV_OR_CACHE_BASENAMES: &[&str] = &["desktop.ini", "thumbs.db", ".ds_store"];

const DEV_OR_CACHE_EXTENSIONS: &[&str] = &["pyc", "pyo", "rlib", "rmeta", "pdb", "ilk", "lnk"];

/// `true` when `path` lives inside a developer build/VCS/virtualenv or browser/GPU cache
/// directory, or is a known metadata/build-artifact file.
///
/// Only suppresses weak/heuristic signals (rename bursts, unique-read exfil counts, header
/// magic tracking). Never used for definitive signals (canaries, watchdog kills, recovery
/// disable commands, volume tamper, YARA/hash matches).
pub fn is_dev_or_cache_path(path: &Path) -> bool {
    let normalized = crate::lineage::normalize_path(path);
    if normalized.is_empty() {
        return false;
    }
    if DEV_OR_CACHE_SEGMENTS
        .iter()
        .any(|segment| normalized.contains(segment))
    {
        return true;
    }
    let basename = normalized
        .rsplit('\\')
        .next()
        .unwrap_or(normalized.as_str());
    if DEV_OR_CACHE_BASENAMES.contains(&basename) {
        return true;
    }
    if let Some((_, ext)) = basename.rsplit_once('.') {
        if DEV_OR_CACHE_EXTENSIONS.contains(&ext) {
            return true;
        }
    }
    false
}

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
        // A window that starts ahead of the clock was opened before a backwards clock step;
        // `saturating_sub` alone would hold it (and its "already counted" flags) open until
        // the clock caught up, the same trap the scorer closes with this tolerance.
        now_ms.saturating_add(crate::scorer::CLOCK_REWIND_TOLERANCE_MS) >= self.started_ms
            && now_ms.saturating_sub(self.started_ms) < window_ms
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
        self.pids.retain(|_, pid| pid.is_open(now_ms, window));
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
        if is_dev_or_cache_path(new) {
            return RenameVerdict::Ignored {
                reason: "dev_or_cache_path",
            };
        }
        if is_benign_container(new) {
            return RenameVerdict::Ignored {
                reason: "benign_target",
            };
        }
        if let Some(old_path) = old {
            if is_temp_extension(old_path) && !is_temp_extension(new) {
                return RenameVerdict::Ignored {
                    reason: "atomic_save_rename",
                };
            }
            if let (Some(old_ext), Some(new_ext)) = (old_path.extension(), new.extension()) {
                if old_ext
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&new_ext.to_string_lossy())
                {
                    return RenameVerdict::Ignored {
                        reason: "same_extension_rename",
                    };
                }
            }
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

// ---------------------------------------------------------------------------------------
// Phase 4 (Task 4-4): magic-header destruction (intermittent / ENCFORGE-style encryption)
// ---------------------------------------------------------------------------------------

/// Size of the header window verified after a write (first 4 KiB).
pub const HEADER_WINDOW_BYTES: usize = 4_096;
/// Files smaller than this are not tracked (nothing meaningful to keep a header in).
pub const HEADER_MIN_FILE_BYTES: u64 = 4_096;
/// Shannon entropy of the first 4 KiB that counts as "encrypted/random" (bits per byte).
pub const HEADER_DESTRUCTION_ENTROPY: f64 = 7.2;
/// Fixed LRU capacity of [`OpenMagicCache`] (brief §1 Task 4-4.3).
pub const OPEN_MAGIC_CACHE_SLOTS: usize = 512;
/// Safetensors header-length ceiling (`0 < N <= 100 MB`).
const SAFETENSORS_HEADER_MAX: u64 = 100_000_000;

/// Binary formats whose magic sits in the first bytes and never changes under normal writes.
///
/// `SQLite` keeps its 16-byte magic across transactions (only the File Change Counter at
/// offset 24 changes); `.lance` is deliberately absent because its `LANC` marker lives in the
/// 40-byte footer, not the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KnownMagicKind {
    /// `GGUF` (local LLM weights).
    Gguf,
    /// `Safetensors`: u64 LE header length `0 < N <= 100 MB` followed by `{` at offset 8.
    Safetensors,
    /// `SQLite format 3\0` at offset 0.
    Sqlite,
    /// `PK\x03\x04` — ZIP, DOCX/XLSX/PPTX, JAR.
    Zip,
    /// `7z\xBC\xAF\x27\x1C`.
    SevenZip,
    /// `\x89PNG\r\n\x1A\n`.
    Png,
    /// `\xFF\xD8\xFF`.
    Jpeg,
    /// `%PDF-`.
    Pdf,
    /// `PAR1` (Parquet).
    Parquet,
}

impl KnownMagicKind {
    /// Classifies the first bytes of a file; `None` when no known magic is intact.
    ///
    /// `header` only needs the first 16 bytes (`Safetensors` needs 9).
    pub fn from_header(header: &[u8]) -> Option<Self> {
        if header.len() >= 4 {
            if &header[0..4] == b"GGUF" {
                return Some(Self::Gguf);
            }
            if &header[0..4] == b"PK\x03\x04" {
                return Some(Self::Zip);
            }
            if header[0..4] == [0x37, 0x7A, 0xBC, 0xAF]
                && header.len() >= 6
                && header[4] == 0x27
                && header[5] == 0x1C
            {
                return Some(Self::SevenZip);
            }
            if &header[0..4] == b"PAR1" {
                return Some(Self::Parquet);
            }
        }
        if header.len() >= 8 && header[0..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
            return Some(Self::Png);
        }
        if header.len() >= 3 && header[0..3] == [0xFF, 0xD8, 0xFF] {
            return Some(Self::Jpeg);
        }
        if header.len() >= 5 && &header[0..5] == b"%PDF-" {
            return Some(Self::Pdf);
        }
        if header.len() >= 16 && &header[0..16] == b"SQLite format 3\0" {
            return Some(Self::Sqlite);
        }
        if header.len() >= 9 {
            let length = u64::from_le_bytes(header[0..8].try_into().expect("8 bytes"));
            // The official Safetensors spec allows whitespace inside the JSON header (even
            // `{ }`), so offset 8 is `{` and (when present) offset 9 must begin JSON content
            // or whitespace rather than arbitrary binary/random bytes.
            let valid_after_brace = header.len() < 10
                || matches!(header[9], b'"' | b'}' | b' ' | b'\t' | b'\r' | b'\n');
            if length > 0
                && length <= SAFETENSORS_HEADER_MAX
                && header[8] == b'{'
                && valid_after_brace
            {
                return Some(Self::Safetensors);
            }
        }
        None
    }

    /// Stable short name for logs and incident files.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Gguf => "gguf",
            Self::Safetensors => "safetensors",
            Self::Sqlite => "sqlite",
            Self::Zip => "zip",
            Self::SevenZip => "7z",
            Self::Png => "png",
            Self::Jpeg => "jpeg",
            Self::Pdf => "pdf",
            Self::Parquet => "parquet",
        }
    }
}

/// `true` when `header` starts with a known benign container/media/executable magic signature.
///
/// Used by [`HeaderDestructionGuard::check_header`] so converting a file from one legitimate
/// format to another (e.g. PNG → JPEG/WebP, or compressing into GZIP/ZSTD) is never flagged
/// as header destruction.
pub fn has_benign_magic(header: &[u8]) -> bool {
    if KnownMagicKind::from_header(header).is_some() {
        return true;
    }
    // GZIP (RFC 1952): magic `1F 8B` + DEFLATE compression method `08`.
    if header.len() >= 3 && header[0..3] == [0x1F, 0x8B, 0x08] {
        return true;
    }
    // GIF: full 6-byte signature `GIF87a` or `GIF89a`.
    if header.len() >= 6 && (&header[0..6] == b"GIF87a" || &header[0..6] == b"GIF89a") {
        return true;
    }
    // XZ: 6-byte header signature.
    if header.len() >= 6 && header[0..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return true;
    }
    // BZip2: `BZh` + block size `'1'..='9'` + pi magic (or empty-stream EOS magic).
    if header.len() >= 10
        && &header[0..3] == b"BZh"
        && (b'1'..=b'9').contains(&header[3])
        && (header[4..10] == [0x31, 0x41, 0x59, 0x26, 0x53, 0x59]
            || header[4..10] == [0x17, 0x72, 0x45, 0x38, 0x50, 0x90])
    {
        return true;
    }
    // ID3v2: `ID3` + valid version bytes (< 0xFF) + 4 syncsafe MSB-zero size bytes.
    if header.len() >= 10
        && &header[0..3] == b"ID3"
        && header[3] < 0xFF
        && header[4] < 0xFF
        && ((header[6] | header[7] | header[8] | header[9]) & 0x80 == 0)
    {
        return true;
    }
    // RIFF container: `RIFF` + explicit form type (`WEBP`, `WAVE`, or `AVI `).
    if header.len() >= 12
        && &header[0..4] == b"RIFF"
        && matches!(&header[8..12], b"WEBP" | b"WAVE" | b"AVI ")
    {
        return true;
    }
    // BMP (`BITMAPFILEHEADER`): `BM` + zeroed `bfReserved1` and `bfReserved2`.
    if header.len() >= 14 && &header[0..2] == b"BM" && header[6..10] == [0, 0, 0, 0] {
        return true;
    }
    // PE (`IMAGE_DOS_HEADER` + `IMAGE_NT_HEADERS`): `MZ` + in-bounds `e_lfanew` -> `PE\0\0`.
    if header.len() >= 0x44 && &header[0..2] == b"MZ" {
        let pe =
            u32::from_le_bytes([header[0x3C], header[0x3D], header[0x3E], header[0x3F]]) as usize;
        if pe >= 0x40 && pe.saturating_add(4) <= header.len() && &header[pe..pe + 4] == b"PE\0\0" {
            return true;
        }
    }
    if header.len() >= 4 {
        let head4 = &header[0..4];
        if head4 == [0x28, 0xB5, 0x2F, 0xFD] // ZSTD
            || head4 == b"Rar!"
            || head4 == b"OggS"
            || head4 == b"fLaC"
            || head4 == [0x1A, 0x45, 0xDF, 0xA3] // EBML (MKV/WebM)
            || head4 == [0x7F, b'E', b'L', b'F']
        {
            return true;
        }
    }
    if header.len() >= 8
        && (&header[4..8] == b"ftyp" // ISO BMFF (MP4/MOV/HEIC/AVIF)
            || header[0..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
    // OLE2
    {
        return true;
    }
    false
}

fn magic_cache_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase()
}

#[derive(Debug, Clone)]
struct MagicEntry {
    path: String,
    kind: KnownMagicKind,
    tick: u64,
}

/// Fixed 512-slot LRU of `(path -> KnownMagicKind)` recorded at write-open time.
///
/// Bounded by construction: expired/evicted entries leave, and when the table is full the
/// least recently touched entry is replaced (no unbounded path map, `KH-084`).
#[derive(Debug, Clone)]
pub struct OpenMagicCache {
    slots: Vec<MagicEntry>,
    capacity: usize,
    tick: u64,
}

impl Default for OpenMagicCache {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenMagicCache {
    /// Cache with the documented 512 slots.
    pub fn new() -> Self {
        Self::with_capacity(OPEN_MAGIC_CACHE_SLOTS)
    }

    /// Cache with an explicit capacity (tests).
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            slots: Vec::new(),
            capacity: capacity.max(1),
            tick: 0,
        }
    }

    /// Entries currently tracked.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Capacity (512 in production).
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    /// Records (or refreshes) the original magic of `path`.
    pub fn remember(&mut self, path: &Path, kind: KnownMagicKind) {
        let key = magic_cache_key(path);
        let tick = self.next_tick();
        if let Some(entry) = self.slots.iter_mut().find(|entry| entry.path == key) {
            entry.kind = kind;
            entry.tick = tick;
            return;
        }
        if self.slots.len() >= self.capacity {
            if let Some(oldest) = self
                .slots
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.tick)
                .map(|(index, _)| index)
            {
                self.slots.swap_remove(oldest);
            }
        }
        self.slots.push(MagicEntry {
            path: key,
            kind,
            tick,
        });
    }

    /// Looks up `path` and marks it as most recently used.
    pub fn get(&mut self, path: &Path) -> Option<KnownMagicKind> {
        let key = magic_cache_key(path);
        let tick = self.next_tick();
        let entry = self.slots.iter_mut().find(|entry| entry.path == key)?;
        entry.tick = tick;
        Some(entry.kind)
    }

    /// Looks up `path` without touching the LRU order.
    pub fn peek(&self, path: &Path) -> Option<KnownMagicKind> {
        let key = magic_cache_key(path);
        self.slots
            .iter()
            .find(|entry| entry.path == key)
            .map(|entry| entry.kind)
    }

    /// Forgets `path`.
    pub fn remove(&mut self, path: &Path) -> Option<KnownMagicKind> {
        let key = magic_cache_key(path);
        let index = self.slots.iter().position(|entry| entry.path == key)?;
        Some(self.slots.swap_remove(index).kind)
    }
}

/// Before/After magic guard: records a known header at write-open, then flags a write that
/// destroyed it and left the first 4 KiB at high entropy.
#[derive(Debug, Clone, Default)]
pub struct HeaderDestructionGuard {
    cache: OpenMagicCache,
}

impl HeaderDestructionGuard {
    /// Empty guard with the 512-slot cache.
    pub fn new() -> Self {
        Self {
            cache: OpenMagicCache::new(),
        }
    }

    /// The underlying cache (diagnostics/tests).
    pub fn cache(&self) -> &OpenMagicCache {
        &self.cache
    }

    /// Files currently watched between open and write/close.
    pub fn tracked(&self) -> usize {
        self.cache.len()
    }

    /// A file was opened for write: remember its magic when it is large enough and valid.
    ///
    /// Returns the kind that is now watched, or `None` when the file is not tracked (new
    /// file, small file, or no known magic).
    pub fn note_write_open(
        &mut self,
        path: &Path,
        file_size: u64,
        first_bytes: &[u8],
    ) -> Option<KnownMagicKind> {
        if file_size < HEADER_MIN_FILE_BYTES {
            return None;
        }
        let kind = KnownMagicKind::from_header(first_bytes)?;
        self.cache.remember(path, kind);
        Some(kind)
    }

    /// Re-checks a watched file's first 4 KiB after a write or at handle close.
    ///
    /// Returns `Some(original_kind)` exactly once per file when the magic is gone **and** the
    /// header entropy is `>= 7.2` bits/byte (HeaderDestruction). A normal SQLite transaction
    /// keeps the magic (no verdict); an atomic-save rename creates a *new* file with a valid
    /// magic that is tracked on its own open (no verdict). When the magic is gone but the
    /// content is not high-entropy (a legitimate format change), the entry is dropped without
    /// a verdict so a later write cannot resurrect it.
    pub fn check_header(&mut self, path: &Path, header_4k: &[u8]) -> Option<KnownMagicKind> {
        let original = self.cache.peek(path)?;
        if KnownMagicKind::from_header(header_4k) == Some(original) {
            return None;
        }
        self.cache.remove(path);
        if has_benign_magic(header_4k) {
            return None;
        }
        if header_4k.len() < 64 {
            return None;
        }
        if crate::entropy::shannon_entropy(header_4k) >= HEADER_DESTRUCTION_ENTROPY {
            Some(original)
        } else {
            None
        }
    }

    /// Stops watching `path` (handle closed, file deleted/renamed away).
    pub fn forget(&mut self, path: &Path) {
        self.cache.remove(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(text: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(text)
    }

    #[test]
    fn a_backwards_clock_step_closes_the_window_instead_of_muting_the_pid() {
        let mut guard = WeakSignalGuard::new();
        let hour = 3_600_000;
        let first = guard.judge_entropy(7, &path(r"C:\Users\me\Documents\a.bin"), false, hour);
        assert!(first.records());
        // The clock stepped back an hour: the old window must not stay "already counted".
        let after = guard.judge_entropy(7, &path(r"C:\Users\me\Documents\b.bin"), false, 1_000);
        assert!(after.records(), "{after:?}");
        guard.note_canary(8, hour);
        guard.prune(1_000);
        assert!(!guard.facts(8, 1_000).canary_touched);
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

    // ------------------------------------------------ Phase 4: magic headers

    fn header(kind: KnownMagicKind) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        match kind {
            KnownMagicKind::Gguf => bytes[0..4].copy_from_slice(b"GGUF"),
            KnownMagicKind::Safetensors => {
                bytes[0..8].copy_from_slice(&17u64.to_le_bytes());
                bytes[8] = b'{';
                bytes[9] = b' '; // spec: whitespace after `{` is allowed
            }
            KnownMagicKind::Sqlite => bytes[0..16].copy_from_slice(b"SQLite format 3\0"),
            KnownMagicKind::Zip => bytes[0..4].copy_from_slice(b"PK\x03\x04"),
            KnownMagicKind::SevenZip => {
                bytes[0..6].copy_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
            }
            KnownMagicKind::Png => {
                bytes[0..8].copy_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A])
            }
            KnownMagicKind::Jpeg => bytes[0..3].copy_from_slice(&[0xFF, 0xD8, 0xFF]),
            KnownMagicKind::Pdf => bytes[0..5].copy_from_slice(b"%PDF-"),
            KnownMagicKind::Parquet => bytes[0..4].copy_from_slice(b"PAR1"),
        }
        bytes
    }

    fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) as u8
            })
            .collect()
    }

    #[test]
    fn the_magic_table_matches_the_exact_binary_specs() {
        for kind in [
            KnownMagicKind::Gguf,
            KnownMagicKind::Safetensors,
            KnownMagicKind::Sqlite,
            KnownMagicKind::Zip,
            KnownMagicKind::SevenZip,
            KnownMagicKind::Png,
            KnownMagicKind::Jpeg,
            KnownMagicKind::Pdf,
            KnownMagicKind::Parquet,
        ] {
            assert_eq!(KnownMagicKind::from_header(&header(kind)), Some(kind));
        }
        // Safetensors: `{` then a space or an empty `{}` header is still valid...
        let mut empty = vec![0u8; 16];
        empty[0..8].copy_from_slice(&2u64.to_le_bytes());
        empty[8] = b'{';
        empty[9] = b'}';
        assert_eq!(
            KnownMagicKind::from_header(&empty),
            Some(KnownMagicKind::Safetensors)
        );
        // ...but a header length of 0 or over 100 MB is not.
        let mut zero = vec![0u8; 16];
        zero[8] = b'{';
        assert_eq!(KnownMagicKind::from_header(&zero), None);
        let mut huge = vec![0u8; 16];
        huge[0..8].copy_from_slice(&100_000_001u64.to_le_bytes());
        huge[8] = b'{';
        assert_eq!(KnownMagicKind::from_header(&huge), None);
        // `.lance` reads LANC at the footer, so a `LANC` prefix is NOT a header magic.
        assert_eq!(KnownMagicKind::from_header(b"LANC\0\0\0\0\0\0\0\0"), None);
        assert_eq!(KnownMagicKind::from_header(b"not a known file"), None);
    }

    #[test]
    fn header_destruction_needs_magic_loss_and_high_entropy_and_fires_once_per_file() {
        let path = Path::new(r"C:\Users\me\Documents\model.gguf");
        let mut guard = HeaderDestructionGuard::new();
        assert!(guard
            .note_write_open(path, 1024, &header(KnownMagicKind::Gguf))
            .is_none());
        assert_eq!(guard.tracked(), 0, "small files are not tracked");
        assert_eq!(
            guard.note_write_open(path, 1_048_576, &header(KnownMagicKind::Gguf)),
            Some(KnownMagicKind::Gguf)
        );
        assert_eq!(guard.tracked(), 1);

        // Partial write that left the first bytes intact: nothing.
        assert!(guard
            .check_header(path, &header(KnownMagicKind::Gguf))
            .is_none());
        // First 4 KiB overwritten with random bytes: destroyed.
        let destroyed = random_bytes(7, HEADER_WINDOW_BYTES);
        assert_eq!(
            guard.check_header(path, &destroyed),
            Some(KnownMagicKind::Gguf)
        );
        assert_eq!(guard.tracked(), 0, "flagged once, then forgotten");
        assert!(guard.check_header(path, &destroyed).is_none());
    }

    #[test]
    fn sqlite_transactions_atomic_renames_and_format_changes_are_not_header_destruction() {
        let db = Path::new(r"C:\Users\me\Documents\app.sqlite");
        let mut guard = HeaderDestructionGuard::new();
        assert_eq!(
            guard.note_write_open(db, 65_536, &header(KnownMagicKind::Sqlite)),
            Some(KnownMagicKind::Sqlite)
        );
        // Normal transaction: magic intact, only the change counter at offset 24 differs.
        let mut after_tx = header(KnownMagicKind::Sqlite);
        after_tx[24] = 0x42;
        assert!(guard.check_header(db, &after_tx).is_none());
        assert_eq!(guard.tracked(), 1, "still watched");

        // Atomic save: the temp file is a *new* file with a valid magic - tracked as itself,
        // and the old path's entry is replaced, never flagged.
        let new_file = Path::new(r"C:\Users\me\Documents\report.tmp");
        assert_eq!(
            guard.note_write_open(new_file, 65_536, &header(KnownMagicKind::Zip)),
            Some(KnownMagicKind::Zip)
        );
        assert!(guard
            .check_header(new_file, &header(KnownMagicKind::Zip))
            .is_none());
        assert!(guard.check_header(db, &after_tx).is_none());

        // Magic gone but the content is plain text (legit format change): no verdict, and the
        // entry is dropped so a later random write cannot revive it.
        let plain = vec![b'a'; HEADER_WINDOW_BYTES];
        assert!(guard.check_header(db, &plain).is_none());
        assert_eq!(guard.tracked(), 1, "only the .tmp file remains");
        let random = random_bytes(99, HEADER_WINDOW_BYTES);
        assert!(guard.check_header(db, &random).is_none());
    }

    #[test]
    fn the_open_magic_cache_is_a_bounded_lru_of_512_slots() {
        let mut cache = OpenMagicCache::new();
        assert_eq!(cache.capacity(), 512);
        for index in 0..600u32 {
            cache.remember(
                Path::new(&format!(r"C:\docs\f{index}.zip")),
                KnownMagicKind::Zip,
            );
        }
        assert_eq!(cache.len(), OPEN_MAGIC_CACHE_SLOTS);
        assert!(
            cache.peek(Path::new(r"C:\docs\f0.zip")).is_none(),
            "oldest evicted"
        );
        assert_eq!(
            cache.get(Path::new(r"C:\docs\f599.zip")),
            Some(KnownMagicKind::Zip)
        );
        // The path key is case- and separator-normalised.
        assert_eq!(
            cache.peek(Path::new("c:/DOCS/F599.ZIP")),
            Some(KnownMagicKind::Zip)
        );
        assert_eq!(
            cache.remove(Path::new(r"C:\docs\f599.zip")),
            Some(KnownMagicKind::Zip)
        );
        let small = OpenMagicCache::with_capacity(2);
        assert_eq!(small.len(), 0);
    }

    #[test]
    fn expanded_containers_and_atomic_or_same_extension_renames_are_ignored() {
        for name in [
            r"C:\Users\me\Documents\report.hwpx",
            r"C:\Games\MapleStory\Data\Base.wz",
            r"C:\Models\llama.gguf",
            r"C:\Data\app.sqlite",
            r"C:\Users\me\Downloads\big.crdownload",
        ] {
            assert!(is_benign_container(&path(name)), "{name}");
        }
        assert!(!is_benign_container(&path(r"C:\Users\me\Documents\a.bin")));

        let mut guard = WeakSignalGuard::new();
        for index in 0..50u32 {
            assert_eq!(
                guard.note_rename(
                    Some(12),
                    Some(&path(&format!(r"C:\Users\me\work\file{index}.tmp"))),
                    &path(&format!(r"C:\Users\me\work\file{index}.txt")),
                    1_000 + u64::from(index),
                ),
                RenameVerdict::Ignored {
                    reason: "atomic_save_rename"
                }
            );
            assert_eq!(
                guard.note_rename(
                    Some(12),
                    Some(&path(&format!(r"C:\Users\me\work\old{index}.txt"))),
                    &path(&format!(r"C:\Users\me\work\new{index}.TXT")),
                    1_100 + u64::from(index),
                ),
                RenameVerdict::Ignored {
                    reason: "same_extension_rename"
                }
            );
        }
        assert_eq!(guard.facts(12, 1_200).suspect_renames, 0);
    }

    #[test]
    fn safetensors_offset_9_and_benign_format_transitions_do_not_false_positive() {
        let mut bad_st = vec![0u8; 16];
        bad_st[0..8].copy_from_slice(&17u64.to_le_bytes());
        bad_st[8] = b'{';
        bad_st[9] = 0xAA;
        assert_eq!(KnownMagicKind::from_header(&bad_st), None);

        let mut guard = HeaderDestructionGuard::new();
        let img = Path::new(r"C:\Users\me\Pictures\photo.dat");
        let random = random_bytes(123, HEADER_WINDOW_BYTES);
        for (index, magic) in [
            header(KnownMagicKind::Jpeg),
            {
                let mut webp = random.clone();
                webp[0..12].copy_from_slice(b"RIFF\x00\x10\x00\x00WEBP");
                webp
            },
            {
                let mut zstd = random.clone();
                zstd[0..4].copy_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
                zstd
            },
        ]
        .into_iter()
        .enumerate()
        {
            guard.note_write_open(img, 65_536, &header(KnownMagicKind::Png));
            let mut full = magic;
            if full.len() < HEADER_WINDOW_BYTES {
                full.extend_from_slice(&random[full.len()..]);
            }
            assert!(
                guard.check_header(img, &full).is_none(),
                "case {index} should not flag benign magic transition"
            );
        }
        // Genuine random overwrite still fires.
        guard.note_write_open(img, 65_536, &header(KnownMagicKind::Png));
        assert_eq!(guard.check_header(img, &random), Some(KnownMagicKind::Png));
    }

    #[test]
    fn has_benign_magic_rejects_short_prefixes_and_random_ciphertext() {
        // Short/truncated prefixes that previously risked collision must be rejected.
        let mut bare_bm = random_bytes(11, 64);
        bare_bm[0..2].copy_from_slice(b"BM");
        bare_bm[6..10].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        assert!(!has_benign_magic(&bare_bm));

        let mut bare_mz = random_bytes(12, 128);
        bare_mz[0..2].copy_from_slice(b"MZ");
        bare_mz[0x3C..0x40].copy_from_slice(&0x50u32.to_le_bytes());
        bare_mz[0x50..0x54].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        assert!(!has_benign_magic(&bare_mz));

        assert!(!has_benign_magic(&[0x1F, 0x8B, 0x99, 0x00]));
        assert!(!has_benign_magic(b"RIFF\x01\x02\x03\x04XXXX"));
        assert!(!has_benign_magic(b"GIF80z"));
        assert!(!has_benign_magic(b"BZh9\x00\x00\x00\x00\x00\x00"));
        assert!(!has_benign_magic(b"ID3\x03\x00\x00\x80\x00\x00\x00"));

        // Valid spec-compliant headers are accepted.
        let mut valid_pe = vec![0u8; 128];
        valid_pe[0..2].copy_from_slice(b"MZ");
        valid_pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        valid_pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert!(has_benign_magic(&valid_pe));
        assert!(has_benign_magic(
            b"BM\x36\x10\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00"
        ));
        assert!(has_benign_magic(&[0x1F, 0x8B, 0x08, 0x00]));
        assert!(has_benign_magic(b"RIFF\x00\x10\x00\x00WEBP"));
        assert!(has_benign_magic(b"GIF89a"));
        assert!(has_benign_magic(b"BZh9\x31\x41\x59\x26\x53\x59"));
        assert!(has_benign_magic(b"ID3\x03\x00\x00\x00\x00\x00\x10"));

        // 10,000 random 64-byte ciphertext headers must not match benign magic.
        let mut false_hits = 0usize;
        for seed in 0..10_000u64 {
            let sample = random_bytes(seed + 50_000, 64);
            if has_benign_magic(&sample) {
                false_hits += 1;
            }
        }
        assert_eq!(
            false_hits, 0,
            "unexpected benign magic collision in random ciphertext: {false_hits}/10000"
        );
    }
}
