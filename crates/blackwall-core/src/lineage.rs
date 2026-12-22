//! Process lineage (upward + downward), PID-reuse defence and the two-layer trust boundary.
//!
//! Phase 4 (brief v4.4, Task 4-1). The detector sees one PID — a child worker that touched a
//! canary. Two things follow from that:
//!
//! 1. **The parent that keeps spawning workers must stop first.** Freezing only the detected
//!    PID lets an agent process (`python.exe`, `node.exe`) respawn a replacement within
//!    milliseconds. [`LineageTable::resolve_attack_root`] walks *up* the parent chain and
//!    names the highest untrusted ancestor, the **Attack Root**; the responder freezes that
//!    process first and gives every descendant its `ProcessGroupId`, so the behavioural
//!    scorer sums their signals into one group score.
//! 2. **The trust boundary has to be exact, and it has two layers.** A substring test such as
//!    `path.contains("\\windows\\system32")` is both too wide (it accepts
//!    `C:\Temp\windows\system32\evil.exe`) and too narrow (it refuses to freeze
//!    `C:\Windows\System32\cmd.exe`, which an attacker routinely uses as a worker). The
//!    classification below compares against the *real* OS system root and splits images into:
//!
//!    | class | examples | policy |
//!    | :--- | :--- | :--- |
//!    | [`TrustClass::SelfProtected`] | `blackwall-svc.exe`, `blackwall-tray.exe`, `blackwall-wd-*.exe` | never suspend, stop the upward walk |
//!    | [`TrustClass::TrustBoundary`] | `lsass.exe`, `svchost.exe`, `explorer.exe`, `MsMpEng.exe`, `Code.exe` (real paths only) | never suspend, stop the upward walk |
//!    | [`TrustClass::SuspendableLolbin`] | `cmd.exe`, `powershell.exe`, `curl.exe`, `robocopy.exe`, … under `%SystemRoot%` | suspendable inside an attack tree |
//!    | [`TrustClass::Untrusted`] | everything else | suspendable |
//!
//! **PID reuse.** Windows recycles PIDs immediately. Every lineage entry is keyed by
//! [`ProcessKey`] = `(pid, create_time_100ns)` (the `lpCreationTime` of `GetProcessTimes`), and
//! a parent link is only valid when `parent.create_time_100ns <= child.create_time_100ns`. A
//! reversed pair is a recycled PID, so the upward walk stops there instead of pulling an
//! unrelated process into the attack tree.
//!
//! Everything here is pure data and pure functions — no OS calls — so the whole table runs
//! on Linux (`cargo test -p blackwall-core`). The Windows side (`freezer.rs`) only feeds
//! snapshot rows in and reads the resolution out.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::traits::ProcessGroupId;

/// Fixed upper bound on lineage entries (brief §0.2: `4,096 × ~96 B ≈ 384 KB`).
pub const MAX_LINEAGE_ENTRIES: usize = 4_096;
/// How far the upward walk may go before it treats the current process as the root.
pub const MAX_UPWARD_DEPTH: usize = 16;
/// Default lifetime of an entry that is never refreshed (a process that died without an exit
/// event): ten minutes, the same horizon as the runtime's handled-PID table.
pub const DEFAULT_TTL_MS: u64 = 10 * 60 * 1_000;

/// Identity of one process instance: the PID plus the moment it was created.
///
/// Two entries with the same PID and different `create_time_100ns` are two different
/// processes, which is the whole point: a PID alone is reused by Windows almost immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProcessKey {
    /// Process identifier.
    pub pid: u32,
    /// Creation time from `GetProcessTimes` (`lpCreationTime`), in 100 ns ticks since 1601.
    pub create_time_100ns: u64,
}

impl ProcessKey {
    /// Builds a key.
    pub const fn new(pid: u32, create_time_100ns: u64) -> Self {
        Self {
            pid,
            create_time_100ns,
        }
    }
}

/// Where an image sits relative to BlackWall's trust boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustClass {
    /// BlackWall itself and its decoy watchdogs: never suspend, never even evaluate.
    SelfProtected,
    /// OS core / session / broker / security products / interactive shell hosts: never
    /// suspend, and the upward walk stops *before* them.
    TrustBoundary,
    /// Dual-use system interpreter or LOLBin (`%SystemRoot%\System32\cmd.exe`, `curl.exe`, …):
    /// suspendable when it is part of an attack tree.
    SuspendableLolbin,
    /// Everything else.
    Untrusted,
}

impl TrustClass {
    /// `true` when no code path may ever suspend this image.
    pub const fn is_never_suspend(self) -> bool {
        matches!(self, TrustClass::SelfProtected | TrustClass::TrustBoundary)
    }

    /// Short stable name for logs and incidents.
    pub const fn name(self) -> &'static str {
        match self {
            TrustClass::SelfProtected => "self_protected",
            TrustClass::TrustBoundary => "trust_boundary",
            TrustClass::SuspendableLolbin => "suspendable_lolbin",
            TrustClass::Untrusted => "untrusted",
        }
    }
}

/// Layer A — OS core, session, broker and security processes (never suspend).
pub const TRUST_BOUNDARY_IMAGES: &[&str] = &[
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "dwm.exe",
    "sihost.exe",
    "taskhostw.exe",
    "spoolsv.exe",
    "wmiprvse.exe",
    "taskeng.exe",
    "vssvc.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchapp.exe",
    "searchhost.exe",
    "prevhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "smartscreen.exe",
    "securityhealthservice.exe",
    "explorer.exe",
    "msmpeng.exe",
    "nissrv.exe",
];

/// Interactive terminal / IDE hosts that are trusted only when they live where they belong.
pub const INTERACTIVE_HOST_IMAGES: &[&str] = &[
    "windowsterminal.exe",
    "openconsole.exe",
    "conhost.exe",
    "code.exe",
];

/// Installed IDE / terminal hosts trusted when running from a standard install root.
pub const INSTALLED_HOST_IMAGES: &[&str] = &[
    "code.exe",
    "cursor.exe",
    "antigravity.exe",
    "windsurf.exe",
    "devenv.exe",
    "idea64.exe",
    "pycharm64.exe",
    "clion64.exe",
    "rider64.exe",
    "webstorm64.exe",
    "goland64.exe",
    "wezterm-gui.exe",
    "alacritty.exe",
    "windowsterminal.exe",
    "openconsole.exe",
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "firefox.exe",
    "whale.exe",
    "opera.exe",
    "vivaldi.exe",
    "steam.exe",
    "riotclientservices.exe",
    "epicgameslauncher.exe",
    "battle.net.exe",
    "kakaotalk.exe",
    "discord.exe",
    "slack.exe",
    "claude.exe",
    "unity hub.exe",
];

fn is_installed_app_dir(normalized: &str) -> bool {
    normalized.contains("\\program files\\")
        || normalized.contains("\\program files (x86)\\")
        || normalized.contains("\\appdata\\local\\programs\\")
        || normalized.contains("\\appdata\\local\\jetbrains\\toolbox\\apps\\")
        || normalized.contains("\\appdata\\local\\anthropicclaude\\")
        || normalized.contains("\\appdata\\local\\discord\\")
        || normalized.contains("\\appdata\\local\\slack\\")
        || normalized.contains("\\appdata\\local\\google\\chrome\\")
        || normalized.contains("\\appdata\\local\\bravesoftware\\")
        || normalized.contains("\\appdata\\local\\vivaldi\\")
        || normalized.contains("\\appdata\\local\\naver\\naver whale\\")
}

/// Layer A boundaries whose child was spawned *through* a broker (`WmiPrvSE` → `cmd.exe`,
/// `svchost` → scheduled task). The broker is left alone; the child subtree is frozen and
/// the incident records `spawn_broker_boundary: true`.
pub const SPAWN_BROKERS: &[&str] = &[
    "wmiprvse.exe",
    "svchost.exe",
    "taskeng.exe",
    "services.exe",
    "taskhostw.exe",
    "wininit.exe",
];

/// Layer B — dual-use interpreters / system LOLBins, suspendable in an attack tree.
pub const LOLBINS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "cscript.exe",
    "wscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "curl.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "robocopy.exe",
    "tar.exe",
];

/// Sub-directories of `%SystemRoot%` whose images count as OS system binaries.
const SYSTEM_SUBDIRS: &[&str] = &["\\system32\\", "\\syswow64\\", "\\winsxs\\"];

/// Lower-cases a Windows path, uses `\` separators and strips the `\\?\` verbatim prefix.
///
/// The function is textual on purpose: it runs the same on Linux tests where `Path` does not
/// know Windows separators, and the classifier must never depend on the host filesystem.
pub fn normalize_path(path: &Path) -> String {
    let mut text = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if let Some(stripped) = text.strip_prefix("\\\\?\\") {
        text = stripped.to_string();
    }
    while text.len() > 3 && text.ends_with('\\') {
        text.pop();
    }
    text
}

/// Normalised system root without a trailing separator (e.g. `c:\windows`).
fn normalized_root(system_root: &Path) -> String {
    let root = normalize_path(system_root);
    root.trim_end_matches('\\').to_string()
}

/// Last path component, lower-cased.
pub fn image_basename(path: &Path) -> String {
    let text = normalize_path(path);
    text.rsplit('\\').next().unwrap_or("").to_string()
}

/// `true` when `image` is inside the real OS system root (`%SystemRoot%\...`).
pub fn is_under_system_root(image: &Path, system_root: &Path) -> bool {
    let root = normalized_root(system_root);
    let image = normalize_path(image);
    image.len() > root.len() + 1
        && image.starts_with(&root)
        && image.as_bytes().get(root.len()) == Some(&b'\\')
}

/// `true` when `image` is an OS system binary: under `%SystemRoot%\System32|SysWOW64|WinSxS`
/// or the root `explorer.exe`. Used to decide when an image-specific WFP `AppId` block is
/// safe to add (system LOLBins get remote-IP blocks + suspension instead, so they never go
/// globally dead for the user).
pub fn is_system_binary(image: &Path, system_root: &Path) -> bool {
    if !is_under_system_root(image, system_root) {
        return false;
    }
    let image_text = normalize_path(image);
    let root = normalized_root(system_root);
    if SYSTEM_SUBDIRS
        .iter()
        .any(|sub| image_text.starts_with(&format!("{root}{sub}")))
    {
        return true;
    }
    image_text == format!("{root}\\explorer.exe")
}

/// Folders BlackWall's own programs run from, besides the folder of the running executable.
static OWN_IMAGE_DIRS: std::sync::RwLock<Vec<String>> = std::sync::RwLock::new(Vec::new());

/// Registers a folder BlackWall's own programs run from (the service's watchdog folder).
pub fn register_own_image_dir(dir: &Path) {
    let dir = normalize_path(dir);
    let mut dirs = match OWN_IMAGE_DIRS.write() {
        Ok(dirs) => dirs,
        Err(poisoned) => poisoned.into_inner(),
    };
    if !dir.is_empty() && !dirs.contains(&dir) {
        dirs.push(dir);
    }
}

/// `true` when `image` is one of BlackWall's own programs (`blackwall-svc.exe`,
/// `blackwall-tray.exe`, a `blackwall-wd-*.exe` decoy).
///
/// The name alone proves nothing — anyone can call a payload `blackwall-tray.exe` — so it
/// counts only in the folder of the running executable or in one registered with
/// [`register_own_image_dir`].
pub fn is_own_image(image: &Path) -> bool {
    static EXE_DIR: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let text = normalize_path(image);
    let Some((dir, name)) = text.rsplit_once('\\') else {
        return false;
    };
    let named = name == "blackwall-svc.exe"
        || name == "blackwall-tray.exe"
        || (name.starts_with("blackwall-wd-") && name.ends_with(".exe"));
    if !named {
        return false;
    }
    let exe_dir = EXE_DIR.get_or_init(|| {
        std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(normalize_path))
    });
    if exe_dir.as_deref() == Some(dir) {
        return true;
    }
    match OWN_IMAGE_DIRS.read() {
        Ok(dirs) => dirs.iter().any(|own| own == dir),
        Err(poisoned) => poisoned.into_inner().iter().any(|own| own == dir),
    }
}

/// Classifies one image into the trust boundary layers.
pub fn classify_image(image: &Path, system_root: &Path) -> TrustClass {
    if image.as_os_str().is_empty() {
        return TrustClass::Untrusted;
    }
    if is_own_image(image) {
        return TrustClass::SelfProtected;
    }
    let name = image_basename(image);

    let under_root = is_under_system_root(image, system_root);
    if under_root {
        // `WinSxS` is the OS component store: an image running straight from there is a
        // system component, never a suspect worth suspending.
        let root = normalized_root(system_root);
        if normalize_path(image).starts_with(&format!("{root}\\winsxs\\")) {
            return TrustClass::TrustBoundary;
        }
        if TRUST_BOUNDARY_IMAGES.contains(&name.as_str()) {
            return TrustClass::TrustBoundary;
        }
        if INTERACTIVE_HOST_IMAGES.contains(&name.as_str()) {
            return TrustClass::TrustBoundary;
        }
        if LOLBINS.contains(&name.as_str()) {
            return TrustClass::SuspendableLolbin;
        }
        return TrustClass::Untrusted;
    }

    // Installed IDE / terminal hosts live in `Program Files` (including `WindowsApps`),
    // `%LOCALAPPDATA%\Programs`, or JetBrains Toolbox. A copy in `%TEMP%` or `Public` is not
    // trusted.
    if INSTALLED_HOST_IMAGES.contains(&name.as_str()) {
        let text = normalize_path(image);
        if is_installed_app_dir(&text) {
            return TrustClass::TrustBoundary;
        }
    }
    if matches!(
        name.as_str(),
        "language_server.exe" | "language_server_windows_x64.exe"
    ) {
        let text = normalize_path(image);
        if text.contains("\\appdata\\local\\programs\\antigravity\\resources\\bin\\")
            || text.contains("\\program files\\antigravity\\resources\\bin\\")
        {
            return TrustClass::TrustBoundary;
        }
    }
    TrustClass::Untrusted
}

/// `true` when this trust boundary is a spawn broker (see [`SPAWN_BROKERS`]).
pub fn is_spawn_broker(image: &Path) -> bool {
    SPAWN_BROKERS.contains(&image_basename(image).as_str())
}

/// What the upward walk concluded for one detected process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackRoot {
    /// Highest untrusted (or suspendable-LOLBin) ancestor. `None` when the detected process
    /// itself is a never-suspend boundary — nothing may be frozen.
    pub root: Option<ProcessKey>,
    /// Image of the attack root, when it was recorded.
    pub image_path: Option<PathBuf>,
    /// The never-suspend boundary the walk stopped at, when there was one.
    pub boundary: Option<ProcessKey>,
    /// Class of that boundary.
    pub boundary_class: Option<TrustClass>,
    /// `true` when the boundary was a spawn broker (`WmiPrvSE`, `svchost`, …).
    pub spawn_broker_boundary: bool,
    /// How many parent links were walked.
    pub walked: usize,
}

impl AttackRoot {
    /// Process group the whole attack tree is scored under.
    pub fn group(&self, fallback: ProcessKey) -> ProcessGroupId {
        ProcessGroupId::for_pid(self.root.unwrap_or(fallback).pid)
    }
}

#[derive(Debug, Clone)]
struct LineageEntry {
    key: ProcessKey,
    parent_pid: u32,
    image_path: Option<PathBuf>,
    last_seen_ms: u64,
}

/// Fixed-capacity table of live process identities and their parent links.
#[derive(Debug, Clone)]
pub struct LineageTable {
    system_root: PathBuf,
    max_entries: usize,
    ttl_ms: u64,
    entries: HashMap<ProcessKey, LineageEntry>,
    order: VecDeque<ProcessKey>,
    /// PIDs that are never crossed on the upward walk (the service itself and the harness /
    /// protected processes it was told to leave alone). Phase 4: they are trust boundaries,
    /// so an attacker spawned from a protected shell is its own Attack Root rather than
    /// dragging the harness into the frozen tree.
    boundary_pids: Vec<u32>,
}

impl LineageTable {
    /// Table with the documented capacity and TTL, for a given OS system root.
    pub fn new(system_root: impl Into<PathBuf>) -> Self {
        Self::with_limits(system_root, MAX_LINEAGE_ENTRIES, DEFAULT_TTL_MS)
    }

    /// Table with explicit limits (tests).
    pub fn with_limits(system_root: impl Into<PathBuf>, max_entries: usize, ttl_ms: u64) -> Self {
        Self {
            system_root: {
                let root = system_root.into();
                if root.as_os_str().is_empty() {
                    PathBuf::from(r"C:\Windows")
                } else {
                    root
                }
            },
            max_entries: max_entries.max(1),
            ttl_ms,
            entries: HashMap::new(),
            order: VecDeque::new(),
            boundary_pids: Vec::new(),
        }
    }

    /// Marks `pid` as an un-crossable boundary (never frozen, walk stops below it).
    pub fn mark_boundary_pid(&mut self, pid: u32) {
        if pid == 0 || self.boundary_pids.contains(&pid) || self.boundary_pids.len() >= 64 {
            return;
        }
        self.boundary_pids.push(pid);
    }

    /// `true` when `pid` was marked as a boundary.
    pub fn is_boundary_pid(&self, pid: u32) -> bool {
        self.boundary_pids.contains(&pid)
    }

    /// The OS system root this table classifies against.
    pub fn system_root(&self) -> &Path {
        &self.system_root
    }

    /// Replaces the system root (the service learns it from `GetSystemWindowsDirectoryW`).
    pub fn set_system_root(&mut self, system_root: impl Into<PathBuf>) {
        let root = system_root.into();
        if !root.as_os_str().is_empty() {
            self.system_root = root;
        }
    }

    /// Number of live entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when nothing is tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Fixed capacity.
    pub fn capacity(&self) -> usize {
        self.max_entries
    }

    /// Records a process start (or refreshes a known key).
    ///
    /// When the table is full, expired entries are purged first and only then is the oldest
    /// entry evicted (the `KH-084` rule). Returns the key that was recorded.
    pub fn note_process(
        &mut self,
        pid: u32,
        parent_pid: u32,
        create_time_100ns: u64,
        image: Option<&Path>,
        now_ms: u64,
    ) -> ProcessKey {
        let key = ProcessKey::new(pid, create_time_100ns);
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.parent_pid = parent_pid;
            if let Some(image) = image {
                entry.image_path = Some(image.to_path_buf());
            }
            entry.last_seen_ms = now_ms;
            return key;
        }
        if self.entries.len() >= self.max_entries {
            self.purge_expired(now_ms);
            while self.entries.len() >= self.max_entries {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(
            key,
            LineageEntry {
                key,
                parent_pid,
                image_path: image.map(Path::to_path_buf),
                last_seen_ms: now_ms,
            },
        );
        self.order.push_back(key);
        key
    }

    /// Forgets the newest entry with this PID (a process exit event names only the PID).
    pub fn note_exit(&mut self, pid: u32) -> bool {
        let newest = self
            .entries
            .values()
            .filter(|entry| entry.key.pid == pid)
            .max_by_key(|entry| entry.key.create_time_100ns)
            .map(|entry| entry.key);
        match newest {
            Some(key) => {
                self.entries.remove(&key);
                self.order.retain(|candidate| *candidate != key);
                true
            }
            None => false,
        }
    }

    /// Drops entries that have not been refreshed within the TTL. Returns how many went.
    pub fn purge_expired(&mut self, now_ms: u64) -> usize {
        if self.ttl_ms == 0 {
            return 0;
        }
        let ttl = self.ttl_ms;
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| now_ms.saturating_sub(entry.last_seen_ms) < ttl);
        if self.entries.len() != before {
            self.order.retain(|key| self.entries.contains_key(key));
        }
        before - self.entries.len()
    }

    /// Looks up one process key.
    pub fn image_of(&self, key: ProcessKey) -> Option<&Path> {
        self.entries
            .get(&key)
            .and_then(|entry| entry.image_path.as_deref())
    }

    /// Finds the newest entry with this PID whose creation time is not after `not_after`.
    pub fn latest_key_for_pid(&self, pid: u32, not_after_100ns: u64) -> Option<ProcessKey> {
        self.entries
            .values()
            .filter(|entry| entry.key.pid == pid && entry.key.create_time_100ns <= not_after_100ns)
            .max_by_key(|entry| entry.key.create_time_100ns)
            .map(|entry| entry.key)
    }

    /// The valid parent of `key`, or `None` when the recorded parent PID belongs to a process
    /// created *after* the child (PID reuse) or is no longer in the table.
    pub fn resolve_parent(&self, key: ProcessKey) -> Option<ProcessKey> {
        let entry = self.entries.get(&key)?;
        let parent_pid = entry.parent_pid;
        if parent_pid == 0 || parent_pid == key.pid {
            return None;
        }
        let parent = self.latest_key_for_pid(parent_pid, key.create_time_100ns)?;
        if parent.create_time_100ns > key.create_time_100ns {
            return None;
        }
        Some(parent)
    }

    /// Classifies the image of a key (unknown images are untrusted; marked boundary PIDs are
    /// trust boundaries whatever their image).
    pub fn class_of(&self, key: ProcessKey) -> TrustClass {
        if self.boundary_pids.contains(&key.pid) {
            return TrustClass::TrustBoundary;
        }
        match self.image_of(key) {
            Some(image) => classify_image(image, &self.system_root),
            None => TrustClass::Untrusted,
        }
    }

    /// Walks upward from `start` to the highest suspendable ancestor (the Attack Root).
    ///
    /// The walk stops at the first never-suspend boundary: the process just below it becomes
    /// the root and the boundary is reported (with `spawn_broker_boundary` when it is a
    /// broker such as `WmiPrvSE.exe` or `svchost.exe`). If `start` itself is a boundary the
    /// result has `root: None` — nothing may be frozen.
    pub fn resolve_attack_root(&self, start: ProcessKey) -> AttackRoot {
        let start_class = self.class_of(start);
        if start_class.is_never_suspend() {
            return AttackRoot {
                root: None,
                image_path: self.image_of(start).map(Path::to_path_buf),
                boundary: Some(start),
                boundary_class: Some(start_class),
                spawn_broker_boundary: false,
                walked: 0,
            };
        }

        let mut current = start;
        let mut walked = 0usize;
        for _ in 0..MAX_UPWARD_DEPTH {
            let Some(parent) = self.resolve_parent(current) else {
                break;
            };
            let parent_class = self.class_of(parent);
            if parent_class.is_never_suspend() {
                let parent_image = self.image_of(parent).unwrap_or(Path::new(""));
                let protected_boundary = self.boundary_pids.contains(&parent.pid);
                return AttackRoot {
                    root: Some(current),
                    image_path: self.image_of(current).map(Path::to_path_buf),
                    boundary: Some(parent),
                    boundary_class: Some(parent_class),
                    spawn_broker_boundary: !protected_boundary && is_spawn_broker(parent_image),
                    walked: walked + 1,
                };
            }
            current = parent;
            walked += 1;
        }

        AttackRoot {
            root: Some(current),
            image_path: self.image_of(current).map(Path::to_path_buf),
            boundary: None,
            boundary_class: None,
            spawn_broker_boundary: false,
            walked,
        }
    }

    /// Process group of `key` (the pid of its Attack Root, or its own pid when it is one).
    pub fn group_of(&self, key: ProcessKey) -> ProcessGroupId {
        self.resolve_attack_root(key).group(key)
    }

    /// PID + creation time of that key (for callers that only hold a PID from a scorer).
    pub fn key_of_pid(&self, pid: u32) -> Option<ProcessKey> {
        self.latest_key_for_pid(pid, u64::MAX)
    }

    /// Distinct PIDs currently tracked under `group` (the Attack Root's pid).
    ///
    /// Used by the exfiltration gate: every member of the suspect tree is asked for its
    /// active sockets, not only the process that did the reading.
    pub fn pids_in_group(&self, group: u64) -> Vec<u32> {
        let mut pids: Vec<u32> = self
            .entries
            .keys()
            .filter(|key| self.group_of(**key).0 == group)
            .map(|key| key.pid)
            .collect();
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    /// Every tracked descendant of `root` (excluding `root`), following valid parent links.
    pub fn descendants(&self, root: ProcessKey) -> Vec<ProcessKey> {
        let mut result = Vec::new();
        let mut frontier = vec![root];
        let mut seen: Vec<ProcessKey> = vec![root];
        while let Some(current) = frontier.pop() {
            for entry in self.entries.values() {
                if seen.contains(&entry.key) {
                    continue;
                }
                if entry.parent_pid == current.pid
                    && entry.key.create_time_100ns >= current.create_time_100ns
                    && self.resolve_parent(entry.key) == Some(current)
                {
                    seen.push(entry.key);
                    result.push(entry.key);
                    frontier.push(entry.key);
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> LineageTable {
        LineageTable::new(r"C:\Windows")
    }

    fn add(table: &mut LineageTable, pid: u32, ppid: u32, created: u64, image: &str) {
        table.note_process(pid, ppid, created, Some(Path::new(image)), created / 10_000);
    }

    #[test]
    fn a_substring_spoofed_system32_path_is_not_a_system_image() {
        let root = Path::new(r"C:\Windows");
        assert_eq!(
            classify_image(Path::new(r"C:\Temp\windows\system32\evil.exe"), root),
            TrustClass::Untrusted
        );
        assert_eq!(
            classify_image(Path::new(r"C:\Windows\System32\svchost.exe"), root),
            TrustClass::TrustBoundary
        );
        assert_eq!(
            classify_image(Path::new(r"C:\Windows\WinSxS\a\svchost.exe"), root),
            TrustClass::TrustBoundary
        );
        assert_eq!(
            classify_image(Path::new(r"C:\Windows\WinSxS\a\b.exe"), root),
            TrustClass::TrustBoundary
        );
        assert_eq!(
            classify_image(Path::new(r"C:\Windows\Temp\evil.exe"), root),
            TrustClass::Untrusted
        );
        assert!(!is_system_binary(
            Path::new(r"C:\Windows\Temp\evil.exe"),
            root
        ));
        assert!(!is_system_binary(
            Path::new(r"C:\Temp\windows\system32\evil.exe"),
            root
        ));
        assert!(is_system_binary(
            Path::new(r"C:\Windows\System32\cmd.exe"),
            root
        ));
    }

    #[test]
    fn the_real_system_root_is_configurable_and_verbatim_prefixes_are_stripped() {
        let root = Path::new(r"D:\WinNT");
        assert_eq!(
            classify_image(Path::new(r"\\?\D:\WinNT\System32\lsass.exe"), root),
            TrustClass::TrustBoundary
        );
        assert_eq!(
            classify_image(Path::new(r"C:\Windows\System32\lsass.exe"), root),
            TrustClass::Untrusted
        );
        assert_eq!(
            classify_image(
                Path::new(r"\\?\C:\Windows\SysWOW64\CMD.EXE"),
                Path::new(r"C:\Windows")
            ),
            TrustClass::SuspendableLolbin
        );
    }

    #[test]
    fn lolbins_under_system32_are_suspendable_but_system_cores_are_not() {
        let root = Path::new(r"C:\Windows");
        for name in [
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "cscript.exe",
            "wscript.exe",
            "mshta.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "curl.exe",
            "certutil.exe",
            "bitsadmin.exe",
            "robocopy.exe",
            "tar.exe",
        ] {
            let path = PathBuf::from(format!(r"C:\Windows\System32\{name}"));
            assert_eq!(
                classify_image(&path, root),
                TrustClass::SuspendableLolbin,
                "{name}"
            );
        }
        for name in [
            "lsass.exe",
            "svchost.exe",
            "csrss.exe",
            "smss.exe",
            "wininit.exe",
            "services.exe",
            "winlogon.exe",
            "dwm.exe",
            "sihost.exe",
            "taskhostw.exe",
            "spoolsv.exe",
            "WmiPrvSE.exe",
            "taskeng.exe",
            "VSSVC.exe",
            "SearchIndexer.exe",
            "SearchProtocolHost.exe",
            "MsMpEng.exe",
            "NisSrv.exe",
            "WindowsTerminal.exe",
            "OpenConsole.exe",
            "conhost.exe",
        ] {
            let path = PathBuf::from(format!(r"C:\Windows\System32\{name}"));
            assert!(classify_image(&path, root).is_never_suspend(), "{name}");
        }
        assert!(classify_image(Path::new(r"C:\Windows\explorer.exe"), root).is_never_suspend());
        assert_eq!(
            classify_image(Path::new(r"C:\Temp\cmd.exe"), root),
            TrustClass::Untrusted
        );
    }

    #[test]
    fn self_protected_images_and_installed_ide_hosts() {
        let root = Path::new(r"C:\Windows");
        // BlackWall's own names count only in BlackWall's own folders: the running
        // executable's, and the watchdog folder the service registers.
        register_own_image_dir(Path::new(r"C:\Program Files\BlackWall"));
        register_own_image_dir(Path::new(r"C:\ProgramData\BlackWall\Quarantine\watchdogs"));
        for own in [
            r"C:\Program Files\BlackWall\blackwall-svc.exe",
            r"C:\Program Files\BlackWall\blackwall-tray.exe",
            r"C:\ProgramData\BlackWall\Quarantine\watchdogs\blackwall-wd-3.exe",
        ] {
            assert_eq!(
                classify_image(Path::new(own), root),
                TrustClass::SelfProtected,
                "{own}"
            );
        }
        // The same names anywhere else are a disguise, and stay suspendable.
        for disguised in [
            r"C:\x\blackwall-wd-3.exe",
            r"C:\Users\me\Downloads\blackwall-tray.exe",
            r"C:\Program Files\BlackWall\sub\blackwall-svc.exe",
        ] {
            assert_eq!(
                classify_image(Path::new(disguised), root),
                TrustClass::Untrusted,
                "{disguised}"
            );
        }
        assert_eq!(
            classify_image(
                Path::new(r"C:\Users\me\AppData\Local\Programs\Microsoft VS Code\Code.exe"),
                root
            ),
            TrustClass::TrustBoundary
        );
        assert_eq!(
            classify_image(Path::new(r"C:\Temp\Code.exe"), root),
            TrustClass::Untrusted
        );
        for installed in [
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.20\WindowsTerminal.exe",
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.20\OpenConsole.exe",
            r"C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\devenv.exe",
            r"C:\Users\me\AppData\Local\Programs\cursor\Cursor.exe",
            r"C:\Users\me\AppData\Local\JetBrains\Toolbox\apps\IDEA-U\ch-0\bin\idea64.exe",
            r"C:\Windows\System32\smartscreen.exe",
            r"C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchApp.exe",
        ] {
            assert_eq!(
                classify_image(Path::new(installed), root),
                TrustClass::TrustBoundary,
                "{installed}"
            );
        }
        for spoofed in [
            r"C:\Temp\Cursor.exe",
            r"C:\Users\Public\idea64.exe",
            r"C:\Users\Public\WindowsTerminal.exe",
            r"C:\Temp\devenv.exe",
        ] {
            assert_eq!(
                classify_image(Path::new(spoofed), root),
                TrustClass::Untrusted,
                "{spoofed}"
            );
        }
    }

    #[test]
    fn the_upward_walk_finds_the_agent_root_and_stops_at_a_boundary() {
        let mut table = table();
        add(&mut table, 400, 300, 100, r"C:\Windows\explorer.exe");
        add(&mut table, 500, 400, 200, r"C:\Users\me\agent\python.exe");
        add(&mut table, 501, 500, 300, r"C:\Windows\System32\cmd.exe");
        add(
            &mut table,
            502,
            501,
            400,
            r"C:\Windows\System32\powershell.exe",
        );

        let start = ProcessKey::new(502, 400);
        let root = table.resolve_attack_root(start);
        assert_eq!(root.root, Some(ProcessKey::new(500, 200)));
        assert_eq!(root.boundary, Some(ProcessKey::new(400, 100)));
        assert_eq!(root.boundary_class, Some(TrustClass::TrustBoundary));
        assert!(
            !root.spawn_broker_boundary,
            "explorer is not a spawn broker"
        );
        assert_eq!(root.walked, 3, "502 -> 501 -> 500 -> boundary 400");
        assert_eq!(
            table.group_of(start),
            ProcessGroupId::for_pid(500),
            "every worker shares the attack root's group"
        );
        assert_eq!(
            table.descendants(ProcessKey::new(500, 200)),
            vec![ProcessKey::new(501, 300), ProcessKey::new(502, 400)]
        );
    }

    #[test]
    fn a_broker_spawn_marks_spawn_broker_boundary_and_keeps_the_broker() {
        let mut table = table();
        add(&mut table, 800, 4, 100, r"C:\Windows\System32\WmiPrvSE.exe");
        add(&mut table, 810, 800, 200, r"C:\Windows\System32\cmd.exe");
        add(
            &mut table,
            811,
            810,
            300,
            r"C:\Users\me\AppData\Local\Temp\x.exe",
        );

        let root = table.resolve_attack_root(ProcessKey::new(811, 300));
        assert_eq!(root.root, Some(ProcessKey::new(810, 200)));
        assert_eq!(root.boundary, Some(ProcessKey::new(800, 100)));
        assert!(root.spawn_broker_boundary);
        assert!(root.boundary_class.unwrap().is_never_suspend());
    }

    #[test]
    fn a_marked_boundary_pid_stops_the_upward_walk() {
        let mut table = table();
        // A harness shell (untrusted image) that was passed with --protect-pid: it is a
        // boundary, so the simulator it launched is its own Attack Root, not the harness.
        add(
            &mut table,
            800,
            4,
            50,
            r"C:\Program Files\PowerShell\7\pwsh.exe",
        );
        add(&mut table, 801, 800, 100, r"C:\Temp\blackwall-sim.exe");
        table.mark_boundary_pid(800);

        let root = table.resolve_attack_root(ProcessKey::new(801, 100));
        assert_eq!(root.root, Some(ProcessKey::new(801, 100)));
        assert_eq!(root.boundary, Some(ProcessKey::new(800, 50)));
        assert_eq!(root.boundary_class, Some(TrustClass::TrustBoundary));
        assert!(!root.spawn_broker_boundary);
        assert_eq!(root.walked, 1);
        // The protected process itself is never frozen.
        let boundary = table.resolve_attack_root(ProcessKey::new(800, 50));
        assert_eq!(boundary.root, None);
        assert_eq!(boundary.boundary_class, Some(TrustClass::TrustBoundary));
        // A protected PID that is also a broker name stays reported as a plain boundary.
        assert_eq!(
            table.class_of(ProcessKey::new(800, 50)),
            TrustClass::TrustBoundary
        );
    }

    #[test]
    fn a_reused_parent_pid_is_not_a_parent() {
        let mut table = table();
        // The parent PID 600 now belongs to a process created *after* the child.
        add(
            &mut table,
            600,
            4,
            9_000,
            r"C:\Windows\System32\svchost.exe",
        );
        add(&mut table, 601, 600, 1_000, r"C:\Users\me\x.exe");

        let key = ProcessKey::new(601, 1_000);
        assert_eq!(table.resolve_parent(key), None);
        let root = table.resolve_attack_root(key);
        assert_eq!(root.root, Some(key));
        assert_eq!(root.boundary, None);
        assert_eq!(root.walked, 0);
    }

    #[test]
    fn a_detected_boundary_process_is_never_frozen() {
        let mut table = table();
        add(&mut table, 700, 600, 100, r"C:\Windows\System32\lsass.exe");
        let root = table.resolve_attack_root(ProcessKey::new(700, 100));
        assert_eq!(root.root, None);
        assert_eq!(root.boundary_class, Some(TrustClass::TrustBoundary));
    }

    #[test]
    fn a_lolbin_detected_as_the_offender_is_its_own_root_under_a_boundary() {
        let mut table = table();
        add(&mut table, 900, 4, 100, r"C:\Windows\System32\svchost.exe");
        add(
            &mut table,
            901,
            900,
            200,
            r"C:\Windows\System32\powershell.exe",
        );
        let root = table.resolve_attack_root(ProcessKey::new(901, 200));
        assert_eq!(root.root, Some(ProcessKey::new(901, 200)));
        assert_eq!(root.boundary, Some(ProcessKey::new(900, 100)));
        assert!(root.spawn_broker_boundary);
        assert_eq!(table.group_of(ProcessKey::new(901, 200)).0, 901);
    }

    #[test]
    fn exit_events_forget_the_newest_instance_of_a_pid() {
        let mut table = table();
        add(&mut table, 10, 0, 100, r"C:\a.exe");
        add(&mut table, 10, 0, 200, r"C:\b.exe");
        assert_eq!(table.len(), 2);
        assert!(table.note_exit(10));
        assert_eq!(table.len(), 1);
        assert!(table.image_of(ProcessKey::new(10, 100)).is_some());
        assert!(table.image_of(ProcessKey::new(10, 200)).is_none());
        assert!(!table.note_exit(999));
    }

    #[test]
    fn the_table_is_bounded_and_evicts_the_oldest_after_purging() {
        let mut table = LineageTable::with_limits(r"C:\Windows", 16, 1_000);
        for index in 0..100u32 {
            table.note_process(index, 0, u64::from(index), None, u64::from(index));
            assert!(table.len() <= 16);
        }
        assert!(table.image_of(ProcessKey::new(99, 99)).is_some() || table.len() == 16);
        assert!(table.latest_key_for_pid(99, 99).is_some());
        assert!(table.latest_key_for_pid(0, 99).is_none());
        // After the TTL, the next insert purges instead of evicting a live entry.
        assert_eq!(table.purge_expired(50_000), 16);
        assert!(table.is_empty());
    }

    #[test]
    fn the_parent_choice_prefers_the_instance_alive_at_child_creation() {
        let mut table = table();
        add(&mut table, 42, 0, 100, r"C:\old\x.exe");
        add(&mut table, 43, 42, 150, r"C:\old\child.exe");
        add(&mut table, 42, 0, 500, r"C:\new\x.exe");
        let key = ProcessKey::new(43, 150);
        assert_eq!(table.resolve_parent(key), Some(ProcessKey::new(42, 100)));
    }
}
