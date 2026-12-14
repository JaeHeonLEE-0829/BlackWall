//! Program (MSI) auto-update: the user's policy, the upgrade **hand-off**, and the state
//! file the tray reads (issue #5, TDD 3.3.C target 3).
//!
//! The rule-set updater ([`blackwall_intel::Updater`]) replaces a folder while the service
//! keeps running. Updating *BlackWall itself* is a different animal: the running service is
//! one of the files being replaced, `msiexec` stops it, and two subsystems that exist to
//! notice a dead BlackWall — the decoy watchdog and the SCM restart ladder — will see the
//! service die and the installer start in the same second. Without a written agreement they
//! do exactly the wrong thing:
//!
//! | subsystem | what it does on a normal death | what that costs during an upgrade |
//! | :--- | :--- | :--- |
//! | decoy watchdog | attributes the kill to a fresh process and adds `+90` | freezes `msiexec.exe`, and the MSI then hangs half-installed |
//! | SCM failure ladder | restarts the service after 5 s | the restarted service holds the binaries the MSI wants to replace (`ERROR_SUCCESS_REBOOT_REQUIRED`, or a failed install) |
//! | canary heal | re-creates a decoy the MSI deleted | a decoy written under an installer that is replacing the same folder |
//!
//! So the service does not simply call `msiexec` and exit. It writes a **hand-off**: a small
//! JSON file that says "this death is mine, the installer is `msiexec` started at *t*, it is
//! expected to finish before *t + 20 min*". Every subsystem that would otherwise react asks
//! [`UpgradeHandoff`] first.
//!
//! ## Why the marker is safe to trust
//!
//! A file that suspends self-protection is a file an attacker would like to write, so its
//! trust is deliberately narrow:
//!
//! * it lives in `%ProgramData%\BlackWall`, which the installer ACLs to SYSTEM and
//!   Administrators with `Users` read-only (`install_layout::DATA_ACL`) — the same boundary
//!   the allowlist lives behind;
//! * it is **time bounded**: [`HANDOFF_WINDOW_MS`] after it is written it stops mattering,
//!   so a marker written before a compromise cannot cover a later one;
//! * it can only *excuse two named things*: a restart of the service, and the suspension of
//!   `msiexec.exe`. It never suppresses detection of anything else, never lifts isolation,
//!   and never stops a freeze of another image;
//! * a marker that is malformed, claims a future start time (beyond [`CLOCK_SKEW_MS`]) or
//!   carries an implausible path is [`HandoffRead::Unusable`] — treated as absent, and logged
//!   as tampering by the caller.
//!
//! This module holds no OS calls, so all of it is unit tested on Linux.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// File (under the BlackWall data directory) that holds the user's update policy.
pub const POLICY_FILE: &str = "app_update_policy.json";
/// File that holds the upgrade hand-off marker.
pub const HANDOFF_FILE: &str = "app-upgrade.json";
/// File the service rewrites so the tray and `--doctor` can show the update state.
pub const STATE_FILE: &str = "app_update.json";
/// How long a hand-off stays in force after it was written.
///
/// Twenty minutes is generous for a 30 MB MSI plus a `ServiceControl` stop/start (the
/// measured install is seconds), and short enough that a marker left by a crashed upgrade
/// cannot excuse a restart for the rest of the day.
pub const HANDOFF_WINDOW_MS: u64 = 20 * 60 * 1_000;
/// How far ahead of the local clock a marker's `started_at_ms` may be.
///
/// Two minutes covers an NTP correction and a DST change; a marker dated an hour ahead is a
/// forged one (or a clock that will make the marker appear in force later than it is).
pub const CLOCK_SKEW_MS: u64 = 120 * 1_000;
/// Image name of the installer the hand-off excuses from freezing.
pub const MSIEXEC_IMAGE: &str = "msiexec.exe";
/// Manifest format version of every file in this module.
pub const SCHEMA: u32 = 1;

/// What the user chose to happen when a new version exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppUpdatePolicy {
    /// Never look for a new version (the check does not even run).
    Off,
    /// Look, tell the user, and wait for their answer. The default (owner decision,
    /// 2026-12-14): replacing the program that protects the machine is the user's call.
    #[default]
    Notify,
    /// Apply releases in the background — but only those that do not change the kernel
    /// driver, and never a reboot.
    Auto,
}

impl AppUpdatePolicy {
    /// Stable wire name (`off` / `notify` / `auto`).
    pub const fn name(self) -> &'static str {
        match self {
            AppUpdatePolicy::Off => "off",
            AppUpdatePolicy::Notify => "notify",
            AppUpdatePolicy::Auto => "auto",
        }
    }

    /// Korean label for the tray menu and the settings window.
    pub const fn label_ko(self) -> &'static str {
        match self {
            AppUpdatePolicy::Off => "사용 안 함",
            AppUpdatePolicy::Notify => "알림만 (기본)",
            AppUpdatePolicy::Auto => "자동 적용",
        }
    }

    /// Parses a wire name, case insensitively. `None` for anything else.
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Some(AppUpdatePolicy::Off),
            "notify" | "ask" | "manual" => Some(AppUpdatePolicy::Notify),
            "auto" | "automatic" => Some(AppUpdatePolicy::Auto),
            _ => None,
        }
    }

    /// `true` when this policy makes the service look for releases at all.
    pub const fn checks(self) -> bool {
        !matches!(self, AppUpdatePolicy::Off)
    }

    /// What to do about a release that matched the policy's conditions.
    ///
    /// `driver_changed` comes from the (signed) manifest and is the one field that changes
    /// the answer for `auto`: a release that touches `blackwall_flt.sys` is never installed
    /// without the owner watching, because the driver is only verified inside a VM
    /// (`docs/PROGRESS.md`, `[PENDING_WINDOWS_HOST_VERIFY]`).
    pub const fn decision(self, driver_changed: bool) -> ApplyDecision {
        match self {
            AppUpdatePolicy::Off => ApplyDecision::Disabled,
            AppUpdatePolicy::Notify => ApplyDecision::NotifyOnly(NotifyReason::Policy),
            AppUpdatePolicy::Auto if driver_changed => {
                ApplyDecision::NotifyOnly(NotifyReason::DriverChanged)
            }
            AppUpdatePolicy::Auto => ApplyDecision::AutoApply,
        }
    }
}

impl std::fmt::Display for AppUpdatePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// What the policy says to do with one available release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyDecision {
    /// The user turned updates off: do not even check.
    Disabled,
    /// Tell the user and wait.
    NotifyOnly(NotifyReason),
    /// Download, verify, stage and install without asking.
    AutoApply,
}

impl ApplyDecision {
    /// `true` when the service may launch the installer on its own.
    pub const fn auto(self) -> bool {
        matches!(self, ApplyDecision::AutoApply)
    }

    /// One-line reason for the audit log and the tray.
    pub const fn reason(self) -> &'static str {
        match self {
            ApplyDecision::Disabled => "policy_off",
            ApplyDecision::NotifyOnly(NotifyReason::Policy) => "policy_notify",
            ApplyDecision::NotifyOnly(NotifyReason::DriverChanged) => "driver_changed",
            ApplyDecision::AutoApply => "policy_auto",
        }
    }
}

/// Why an available release is only being announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyReason {
    /// `notify` is the policy.
    Policy,
    /// `auto`, but the release changes the kernel driver (manual install stays).
    DriverChanged,
}

impl NotifyReason {
    /// Korean sentence the tray shows under the version number.
    pub const fn detail_ko(self) -> &'static str {
        match self {
            NotifyReason::Policy => "설정이 '알림만'이라 확인을 기다립니다.",
            NotifyReason::DriverChanged => {
                "커널 드라이버가 바뀌는 릴리즈입니다. VM 확인 뒤 직접 설치해 주십시오."
            }
        }
    }
}

/// On-disk form of [`POLICY_FILE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PolicyDocument {
    #[serde(default = "default_schema")]
    schema: u32,
    #[serde(default)]
    policy: String,
}

fn default_schema() -> u32 {
    SCHEMA
}

/// The policy as loaded, with the reason when the file could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedPolicy {
    /// What the service will do.
    pub policy: AppUpdatePolicy,
    /// Set when the file existed but was not usable; the policy is then the default.
    ///
    /// A deliberately *safe* default: an unreadable policy file must not mean "auto".
    pub problem: Option<String>,
}

/// Reads the policy file, falling back to [`AppUpdatePolicy::Notify`].
///
/// A missing file is not a problem: fresh installs have no policy file and the default is
/// the documented one.
pub fn load_policy(path: &Path) -> LoadedPolicy {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return LoadedPolicy {
                policy: AppUpdatePolicy::default(),
                problem: None,
            }
        }
        Err(error) => {
            return LoadedPolicy {
                policy: AppUpdatePolicy::default(),
                problem: Some(format!("{} cannot be read: {error}", path.display())),
            }
        }
    };
    let document: PolicyDocument = match serde_json::from_str(&text) {
        Ok(document) => document,
        Err(error) => {
            return LoadedPolicy {
                policy: AppUpdatePolicy::default(),
                problem: Some(format!("{} is not policy JSON: {error}", path.display())),
            }
        }
    };
    match AppUpdatePolicy::parse(&document.policy) {
        Some(policy) => LoadedPolicy {
            policy,
            problem: None,
        },
        None => LoadedPolicy {
            policy: AppUpdatePolicy::default(),
            problem: Some(format!(
                "{} names an unknown policy `{}` (off/notify/auto)",
                path.display(),
                document.policy
            )),
        },
    }
}

/// Writes the policy file atomically.
pub fn save_policy(path: &Path, policy: AppUpdatePolicy) -> io::Result<()> {
    let document = PolicyDocument {
        schema: SCHEMA,
        policy: policy.name().to_string(),
    };
    let body = serde_json::to_vec_pretty(&document)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    crate::atomic::replace(path, &body)
}

/// Where the upgrade is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffState {
    /// The service has verified the package and is about to start the installer.
    Preparing,
    /// `msiexec` was started; the service is (or is about to be) stopped by it.
    Installing,
    /// The installer reported success (written by the new version at start-up).
    Installed,
    /// The installer failed or never finished. The old version is intact.
    Failed,
}

impl HandoffState {
    /// Stable wire name.
    pub const fn name(self) -> &'static str {
        match self {
            HandoffState::Preparing => "preparing",
            HandoffState::Installing => "installing",
            HandoffState::Installed => "installed",
            HandoffState::Failed => "failed",
        }
    }

    /// `true` while a hand-off can still excuse a restart or a freeze.
    pub const fn in_flight(self) -> bool {
        matches!(self, HandoffState::Preparing | HandoffState::Installing)
    }
}

/// The written agreement between the updater and everything that watches the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeHandoff {
    /// Format version.
    #[serde(default = "default_schema")]
    pub schema: u32,
    /// Where the upgrade is.
    pub state: HandoffState,
    /// Installed version the upgrade starts from.
    pub from_version: String,
    /// Version being installed.
    pub to_version: String,
    /// Absolute path of the staged package the installer was given.
    pub msi_path: String,
    /// Lowercase hex SHA-256 of that package (the same digest that was verified).
    pub msi_sha256: String,
    /// Unix epoch milliseconds the marker was written.
    pub started_at_ms: u64,
    /// Unix epoch milliseconds after which the marker stops excusing anything.
    pub expires_at_ms: u64,
    /// PID of the installer process (`msiexec`), once it is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_pid: Option<u32>,
    /// Free text for the audit trail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl UpgradeHandoff {
    /// A `preparing` marker for a package that has already passed verification.
    pub fn preparing(
        from_version: &str,
        to_version: &str,
        msi_path: &Path,
        msi_sha256: &str,
        now_ms: u64,
    ) -> Self {
        Self {
            schema: SCHEMA,
            state: HandoffState::Preparing,
            from_version: from_version.to_string(),
            to_version: to_version.to_string(),
            msi_path: msi_path.display().to_string(),
            msi_sha256: msi_sha256.to_ascii_lowercase(),
            started_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(HANDOFF_WINDOW_MS),
            launcher_pid: None,
            detail: None,
        }
    }

    /// Records the installer's PID (the marker is rewritten as `installing`).
    pub fn with_launcher_pid(mut self, pid: u32) -> Self {
        self.state = HandoffState::Installing;
        self.launcher_pid = Some(pid);
        self
    }

    /// A terminal marker (`installed` / `failed`), which excuses nothing.
    pub fn finished(mut self, state: HandoffState, detail: impl Into<String>, now_ms: u64) -> Self {
        self.state = state;
        self.detail = Some(detail.into());
        // A finished marker is kept for the log, so its window is closed immediately.
        self.expires_at_ms = now_ms.min(self.expires_at_ms);
        self
    }

    /// `true` while this marker may excuse a restart or a freeze at `now_ms`.
    pub fn is_active(&self, now_ms: u64) -> bool {
        if !self.state.in_flight() {
            return false;
        }
        if now_ms > self.expires_at_ms {
            return false;
        }
        // A marker dated further ahead than the clock-skew allowance is forged (or the
        // clock moved backwards): either way it must not excuse anything *now*.
        self.started_at_ms <= now_ms.saturating_add(CLOCK_SKEW_MS)
    }

    /// `true` when the service's death right now is the installer's doing.
    ///
    /// Stricter than [`Self::is_active`]: only `installing` counts, because a `preparing`
    /// marker is written by the still-running service and a crash in the milliseconds
    /// between writing it and starting the installer must still be restarted.
    pub fn suppresses_restart(&self, now_ms: u64) -> bool {
        self.state == HandoffState::Installing && self.is_active(now_ms)
    }

    /// `true` when `image` may not be suspended because the hand-off names it.
    ///
    /// Only `msiexec.exe` matches, and only the name — never a PID, because the PID is in
    /// the marker for the log and a reused PID must not inherit the exemption.
    pub fn exempts_image(&self, image: &Path, now_ms: u64) -> bool {
        if !self.is_active(now_ms) {
            return false;
        }
        last_component(&image.display().to_string())
            .is_some_and(|name| name.eq_ignore_ascii_case(MSIEXEC_IMAGE))
    }

    /// One-line `key=value` summary for the audit log.
    pub fn describe(&self) -> String {
        format!(
            "state={} from={} to={} msi={} sha256={} started_at_ms={} expires_at_ms={} launcher_pid={} detail={}",
            self.state.name(),
            self.from_version,
            self.to_version,
            self.msi_path,
            self.msi_sha256,
            self.started_at_ms,
            self.expires_at_ms,
            self.launcher_pid
                .map(|pid| pid.to_string())
                .unwrap_or_else(|| "-".to_string()),
            self.detail.as_deref().unwrap_or("-"),
        )
    }

    /// Writes the marker atomically.
    pub fn write(&self, path: &Path) -> io::Result<()> {
        let body = serde_json::to_vec_pretty(self)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        crate::atomic::replace(path, &body)
    }

    /// Reads the marker at `path`.
    pub fn read(path: &Path) -> HandoffRead {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return HandoffRead::Missing,
            Err(error) => return HandoffRead::Unusable(format!("cannot read: {error}")),
        };
        let handoff: UpgradeHandoff = match serde_json::from_str(&text) {
            Ok(handoff) => handoff,
            Err(error) => return HandoffRead::Unusable(format!("not hand-off JSON: {error}")),
        };
        match handoff.validate() {
            Ok(()) => HandoffRead::Present(Box::new(handoff)),
            Err(reason) => HandoffRead::Unusable(reason),
        }
    }

    /// Rejects the fields an attacker would choose if they could.
    fn validate(&self) -> Result<(), String> {
        if self.msi_path.is_empty() || self.msi_path.len() > 512 {
            return Err("msi_path has an implausible length".to_string());
        }
        if !self.msi_path.to_ascii_lowercase().ends_with(".msi") {
            return Err("msi_path is not an .msi".to_string());
        }
        if self.msi_sha256.len() != 64 || !self.msi_sha256.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("msi_sha256 is not a 32-byte hex digest".to_string());
        }
        if self.expires_at_ms < self.started_at_ms
            || self.expires_at_ms.saturating_sub(self.started_at_ms) > HANDOFF_WINDOW_MS
        {
            return Err("hand-off window is not plausible".to_string());
        }
        for version in [&self.from_version, &self.to_version] {
            if version.is_empty() || version.len() > 64 {
                return Err("a version field has an implausible length".to_string());
            }
        }
        Ok(())
    }

    /// Removes the marker. `Ok(true)` when a file was there.
    pub fn clear(path: &Path) -> io::Result<bool> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }
}

/// The last component of a path written in either Windows or POSIX form.
///
/// `Path::file_name` on Linux treats `\` as an ordinary character, so a Windows image path
/// handed to a cross-platform unit test would compare as its whole string. Splitting on both
/// separators keeps the decision identical on the host that runs it and the host that ships it.
fn last_component(path: &str) -> Option<&str> {
    path.rsplit(['/', '\\']).find(|part| !part.is_empty())
}

/// Result of reading the hand-off marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoffRead {
    /// No upgrade is in progress (or one finished and was cleaned up).
    Missing,
    /// A marker that may still excuse a restart or a freeze.
    Present(Box<UpgradeHandoff>),
    /// A marker that exists but cannot be used. The caller logs it as tampering.
    Unusable(String),
}

/// The marker at `path` if it is in force at `now_ms`.
pub fn active_handoff(path: &Path, now_ms: u64) -> Option<UpgradeHandoff> {
    match UpgradeHandoff::read(path) {
        HandoffRead::Present(handoff) if handoff.is_active(now_ms) => Some(*handoff),
        _ => None,
    }
}

/// Where one release stands, as the tray and `--doctor` show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppUpdatePhase {
    /// Nothing has been checked yet.
    Idle,
    /// The installed version is the latest.
    UpToDate,
    /// A newer release exists and is waiting for the user (`notify`) or for the next tick.
    Available,
    /// Downloaded, verified and staged; the installer has not been started.
    Staged,
    /// The installer was started (the hand-off marker is in force).
    Applying,
    /// The last check or install failed. `detail` says why.
    Failed,
}

impl AppUpdatePhase {
    /// Stable wire name.
    pub const fn name(self) -> &'static str {
        match self {
            AppUpdatePhase::Idle => "idle",
            AppUpdatePhase::UpToDate => "up_to_date",
            AppUpdatePhase::Available => "available",
            AppUpdatePhase::Staged => "staged",
            AppUpdatePhase::Applying => "applying",
            AppUpdatePhase::Failed => "failed",
        }
    }

    /// Korean label for the tray line.
    pub const fn label_ko(self) -> &'static str {
        match self {
            AppUpdatePhase::Idle => "확인 전",
            AppUpdatePhase::UpToDate => "최신 버전",
            AppUpdatePhase::Available => "새 버전 있음",
            AppUpdatePhase::Staged => "설치 준비 완료",
            AppUpdatePhase::Applying => "설치 중",
            AppUpdatePhase::Failed => "확인 실패",
        }
    }
}

/// A release the service knows about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailableRelease {
    /// Version the release installs.
    pub version: String,
    /// Whether it changes the kernel driver (never auto-applied when it does).
    pub driver_changed: bool,
    /// Size of the MSI in bytes.
    pub msi_size: u64,
    /// Unix epoch seconds the release was published.
    pub published_at: i64,
    /// Optional release note (first line is what the tray shows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// A verified package waiting on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedRelease {
    /// Version the package installs.
    pub version: String,
    /// Path of the staged MSI.
    pub path: String,
    /// Verified SHA-256 (lowercase hex).
    pub sha256: String,
    /// Size in bytes.
    pub size: u64,
    /// When it was staged (Unix epoch milliseconds).
    pub staged_at_ms: u64,
}

/// On-disk form of [`STATE_FILE`]: everything the tray needs, in one small document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUpdateState {
    /// Format version.
    #[serde(default = "default_schema")]
    pub schema: u32,
    /// Policy in force when this state was written.
    pub policy: String,
    /// Installed version.
    pub current_version: String,
    /// Where the release stands.
    pub phase: AppUpdatePhase,
    /// The release, when one is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available: Option<AvailableRelease>,
    /// The staged package, when one is verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged: Option<StagedRelease>,
    /// Last check (Unix epoch milliseconds).
    #[serde(default)]
    pub checked_at_ms: u64,
    /// Why the phase changed (error text, decision reason).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AppUpdateState {
    /// A state document with no release information yet.
    pub fn idle(policy: AppUpdatePolicy, current_version: &str, checked_at_ms: u64) -> Self {
        Self {
            schema: SCHEMA,
            policy: policy.name().to_string(),
            current_version: current_version.to_string(),
            phase: AppUpdatePhase::Idle,
            available: None,
            staged: None,
            checked_at_ms,
            detail: None,
        }
    }

    /// The policy this document was written under.
    pub fn policy(&self) -> AppUpdatePolicy {
        AppUpdatePolicy::parse(&self.policy).unwrap_or_default()
    }

    /// `true` when the tray should raise a balloon for this state.
    ///
    /// `notified` is the version the tray already announced, so one release is announced
    /// once no matter how often the file is rewritten.
    pub fn wants_notification(&self, notified: Option<&str>) -> bool {
        let Some(release) = &self.available else {
            return false;
        };
        if matches!(self.phase, AppUpdatePhase::Applying) {
            return false;
        }
        notified != Some(release.version.as_str())
    }

    /// Korean headline for the tray / dashboard.
    pub fn headline_ko(&self) -> String {
        match (&self.available, self.phase) {
            (Some(release), AppUpdatePhase::Available)
            | (Some(release), AppUpdatePhase::Staged) => {
                let driver = if release.driver_changed {
                    " · 드라이버 변경 포함"
                } else {
                    ""
                };
                format!(
                    "새 버전 {} (현재 {}){driver}",
                    release.version, self.current_version
                )
            }
            (Some(release), AppUpdatePhase::Applying) => {
                format!("{} 설치 중입니다", release.version)
            }
            (_, AppUpdatePhase::Failed) => format!(
                "업데이트 확인 실패: {}",
                self.detail.as_deref().unwrap_or("이유 없음")
            ),
            (_, AppUpdatePhase::UpToDate) => format!("최신 버전입니다 ({})", self.current_version),
            _ => format!("업데이트 확인 전 ({})", self.current_version),
        }
    }

    /// Serialises the document.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    /// Parses the document, `None` when it is not one.
    pub fn from_json(text: &str) -> Option<Self> {
        serde_json::from_str(text).ok()
    }

    /// Writes the document atomically.
    pub fn write(&self, path: &Path) -> io::Result<()> {
        let body = serde_json::to_vec_pretty(self)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        crate::atomic::replace(path, &body)
    }

    /// Reads the document, `None` when it is missing or unusable.
    pub fn read(path: &Path) -> Option<Self> {
        Self::from_json(&std::fs::read_to_string(path).ok()?)
    }
}

/// Default path of a state file inside a data directory.
pub fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_FILE)
}

/// Default path of the hand-off marker inside a data directory.
pub fn handoff_path(data_dir: &Path) -> PathBuf {
    data_dir.join(HANDOFF_FILE)
}

/// Default path of the policy file inside a data directory.
pub fn policy_path(data_dir: &Path) -> PathBuf {
    data_dir.join(POLICY_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("bw_upgrade_{name}_{}_{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn digest() -> String {
        "ab".repeat(32)
    }

    #[test]
    fn the_default_policy_is_notify() {
        assert_eq!(AppUpdatePolicy::default(), AppUpdatePolicy::Notify);
        assert_eq!(AppUpdatePolicy::default().name(), "notify");
        assert!(AppUpdatePolicy::Notify.checks());
        assert!(!AppUpdatePolicy::Off.checks());
        assert!(AppUpdatePolicy::Auto.checks());
    }

    #[test]
    fn policy_names_round_trip_and_reject_nonsense() {
        for policy in [
            AppUpdatePolicy::Off,
            AppUpdatePolicy::Notify,
            AppUpdatePolicy::Auto,
        ] {
            assert_eq!(AppUpdatePolicy::parse(policy.name()), Some(policy));
            assert_eq!(policy.to_string(), policy.name());
        }
        assert_eq!(
            AppUpdatePolicy::parse(" AUTO "),
            Some(AppUpdatePolicy::Auto)
        );
        assert_eq!(AppUpdatePolicy::parse("sometimes"), None);
        assert_eq!(AppUpdatePolicy::parse(""), None);
    }

    #[test]
    fn auto_never_installs_a_driver_change_on_its_own() {
        assert_eq!(
            AppUpdatePolicy::Auto.decision(false),
            ApplyDecision::AutoApply
        );
        assert_eq!(
            AppUpdatePolicy::Auto.decision(true),
            ApplyDecision::NotifyOnly(NotifyReason::DriverChanged)
        );
        assert!(!AppUpdatePolicy::Auto.decision(true).auto());
        assert_eq!(
            AppUpdatePolicy::Notify.decision(false),
            ApplyDecision::NotifyOnly(NotifyReason::Policy)
        );
        // Even a driver-less release waits under `notify`.
        assert!(!AppUpdatePolicy::Notify.decision(false).auto());
        assert_eq!(
            AppUpdatePolicy::Off.decision(false),
            ApplyDecision::Disabled
        );
        assert_eq!(AppUpdatePolicy::Off.decision(true), ApplyDecision::Disabled);
    }

    #[test]
    fn a_missing_policy_file_means_the_documented_default_without_a_problem() {
        let dir = scratch("policy_missing");
        let loaded = load_policy(&dir.join(POLICY_FILE));
        assert_eq!(loaded.policy, AppUpdatePolicy::Notify);
        assert!(loaded.problem.is_none());
    }

    #[test]
    fn a_saved_policy_is_read_back() {
        let dir = scratch("policy_roundtrip");
        let path = dir.join(POLICY_FILE);
        save_policy(&path, AppUpdatePolicy::Off).expect("save");
        assert_eq!(load_policy(&path).policy, AppUpdatePolicy::Off);
        save_policy(&path, AppUpdatePolicy::Auto).expect("save");
        assert_eq!(load_policy(&path).policy, AppUpdatePolicy::Auto);
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("\"schema\": 1"), "{text}");
    }

    #[test]
    fn an_unreadable_policy_falls_back_to_notify_and_says_why() {
        let dir = scratch("policy_bad");
        let path = dir.join(POLICY_FILE);
        std::fs::write(&path, b"{ not json").expect("write");
        let loaded = load_policy(&path);
        assert_eq!(loaded.policy, AppUpdatePolicy::Notify);
        assert!(loaded.problem.is_some(), "{loaded:?}");

        std::fs::write(&path, br#"{"schema":1,"policy":"whenever"}"#).expect("write");
        let loaded = load_policy(&path);
        assert_eq!(loaded.policy, AppUpdatePolicy::Notify);
        assert!(loaded
            .problem
            .as_deref()
            .is_some_and(|p| p.contains("whenever")));
    }

    #[test]
    fn a_handoff_is_active_inside_its_window_only() {
        let start = 1_800_000_000_000u64;
        let handoff = UpgradeHandoff::preparing(
            "0.1.0",
            "0.1.1",
            Path::new("/var/lib/blackwall/app-staging/0.1.1/BlackWall.msi"),
            &digest(),
            start,
        );
        assert!(handoff.is_active(start));
        assert!(handoff.is_active(start + 1));
        assert!(handoff.is_active(start + HANDOFF_WINDOW_MS));
        assert!(!handoff.is_active(start + HANDOFF_WINDOW_MS + 1));
        // ...and not while it claims to start in the future.
        assert!(!handoff.is_active(start.saturating_sub(CLOCK_SKEW_MS + 1)));
    }

    #[test]
    fn only_an_installing_handoff_suppresses_a_restart() {
        let start = 1_800_000_000_000u64;
        let preparing = UpgradeHandoff::preparing(
            "0.1.0",
            "0.1.1",
            Path::new("C:/ProgramData/BlackWall/Staging/app/0.1.1/BlackWall.msi"),
            &digest(),
            start,
        );
        assert!(preparing.is_active(start));
        assert!(!preparing.suppresses_restart(start));

        let installing = preparing.clone().with_launcher_pid(4242);
        assert!(installing.suppresses_restart(start));
        assert!(!installing.suppresses_restart(start + HANDOFF_WINDOW_MS + 1));
    }

    #[test]
    fn a_finished_handoff_excuses_nothing() {
        let start = 1_800_000_000_000u64;
        let done = UpgradeHandoff::preparing(
            "0.1.0",
            "0.1.1",
            Path::new("C:/x/BlackWall.msi"),
            &digest(),
            start,
        )
        .with_launcher_pid(1)
        .finished(HandoffState::Installed, "ok", start + 30_000);
        assert!(!done.is_active(start + 30_000));
        assert!(!done.suppresses_restart(start + 30_000));
    }

    #[test]
    fn only_msiexec_is_exempt_and_only_by_name() {
        let start = 1_800_000_000_000u64;
        let handoff = UpgradeHandoff::preparing(
            "0.1.0",
            "0.1.1",
            Path::new("C:/x/BlackWall.msi"),
            &digest(),
            start,
        )
        .with_launcher_pid(4242);
        assert!(handoff.exempts_image(Path::new(r"C:\Windows\System32\msiexec.exe"), start));
        assert!(handoff.exempts_image(Path::new("MSIEXEC.EXE"), start));
        // A process that merely *contains* the name is not the installer.
        assert!(!handoff.exempts_image(Path::new(r"C:\Temp\msiexec.exe (1).tmp"), start));
        assert!(!handoff.exempts_image(Path::new(r"C:\Temp\fake-msiexec.exe.bak"), start));
        assert!(!handoff.exempts_image(Path::new(r"C:\Windows\System32\cmd.exe"), start));
        // Past the window nothing is exempt any more.
        assert!(!handoff.exempts_image(
            Path::new(r"C:\Windows\System32\msiexec.exe"),
            start + HANDOFF_WINDOW_MS + 1
        ));
    }

    #[test]
    fn a_handoff_round_trips_through_disk() {
        let dir = scratch("handoff_roundtrip");
        let path = dir.join(HANDOFF_FILE);
        let start = 1_800_000_000_000u64;
        let handoff = UpgradeHandoff::preparing(
            "0.1.0",
            "0.2.0",
            Path::new("C:/ProgramData/BlackWall/Staging/app/0.2.0/BlackWall.msi"),
            &digest(),
            start,
        )
        .with_launcher_pid(777);
        handoff.write(&path).expect("write");

        let read = UpgradeHandoff::read(&path);
        match read {
            HandoffRead::Present(found) => assert_eq!(*found, handoff),
            other => panic!("expected a present marker, got {other:?}"),
        }
        assert!(UpgradeHandoff::clear(&path).expect("clear"));
        assert_eq!(UpgradeHandoff::read(&path), HandoffRead::Missing);
        assert!(!UpgradeHandoff::clear(&path).expect("clear twice"));
    }

    #[test]
    fn a_stale_marker_is_readable_but_not_active() {
        let dir = scratch("handoff_stale");
        let path = dir.join(HANDOFF_FILE);
        let start = 1_800_000_000_000u64;
        UpgradeHandoff::preparing(
            "0.1.0",
            "0.1.1",
            Path::new("C:/x/BlackWall.msi"),
            &digest(),
            start,
        )
        .with_launcher_pid(9)
        .write(&path)
        .expect("write");
        assert!(active_handoff(&path, start + 1_000).is_some());
        assert!(active_handoff(&path, start + HANDOFF_WINDOW_MS + 1).is_none());
        // The stale file is still there for the audit trail.
        assert!(matches!(
            UpgradeHandoff::read(&path),
            HandoffRead::Present(_)
        ));
    }

    #[test]
    fn a_hostile_marker_is_unusable() {
        let dir = scratch("handoff_hostile");
        let path = dir.join(HANDOFF_FILE);
        let start = 1_800_000_000_000u64;

        // A package that is not an MSI: the field the launcher would use.
        let mut handoff = UpgradeHandoff::preparing(
            "0.1.0",
            "0.1.1",
            Path::new("C:/x/BlackWall.msi"),
            &digest(),
            start,
        );
        handoff.msi_path = r"C:\Windows\System32\cmd.exe".to_string();
        handoff.write(&path).expect("write");
        assert!(matches!(
            UpgradeHandoff::read(&path),
            HandoffRead::Unusable(_)
        ));

        // A window longer than any real upgrade.
        let mut handoff = UpgradeHandoff::preparing(
            "0.1.0",
            "0.1.1",
            Path::new("C:/x/BlackWall.msi"),
            &digest(),
            start,
        );
        handoff.expires_at_ms = start + 10 * HANDOFF_WINDOW_MS;
        handoff.write(&path).expect("write");
        assert!(matches!(
            UpgradeHandoff::read(&path),
            HandoffRead::Unusable(_)
        ));

        // A digest that is not a digest.
        let mut handoff = UpgradeHandoff::preparing(
            "0.1.0",
            "0.1.1",
            Path::new("C:/x/BlackWall.msi"),
            &digest(),
            start,
        );
        handoff.msi_sha256 = "not-a-digest".to_string();
        handoff.write(&path).expect("write");
        assert!(matches!(
            UpgradeHandoff::read(&path),
            HandoffRead::Unusable(_)
        ));

        std::fs::write(&path, b"\x00\x01 not json").expect("write");
        assert!(matches!(
            UpgradeHandoff::read(&path),
            HandoffRead::Unusable(_)
        ));
    }

    #[test]
    fn the_state_document_round_trips_and_announces_once() {
        let dir = scratch("state");
        let path = state_path(&dir);
        let mut state = AppUpdateState::idle(AppUpdatePolicy::Notify, "0.1.0", 1_800_000_000_000);
        state.phase = AppUpdatePhase::Available;
        state.available = Some(AvailableRelease {
            version: "0.2.0".to_string(),
            driver_changed: true,
            msi_size: 31_000_000,
            published_at: 1_799_999_000,
            notes: Some("서명 검증 강화".to_string()),
        });
        state.write(&path).expect("write");

        let read = AppUpdateState::read(&path).expect("read");
        assert_eq!(read, state);
        assert!(read.wants_notification(None));
        assert!(read.wants_notification(Some("0.1.9")));
        // The version the tray already showed is not announced again.
        assert!(!read.wants_notification(Some("0.2.0")));
        assert_eq!(
            read.headline_ko(),
            "새 버전 0.2.0 (현재 0.1.0) · 드라이버 변경 포함"
        );

        // A document that cannot be parsed is not a state (the tray says "unknown").
        std::fs::write(&path, b"{").expect("write");
        assert!(AppUpdateState::read(&path).is_none());
    }

    #[test]
    fn an_idle_state_never_announces_and_an_applying_one_does_not_either() {
        let mut state = AppUpdateState::idle(AppUpdatePolicy::Auto, "0.1.0", 0);
        assert!(!state.wants_notification(None));
        state.available = Some(AvailableRelease {
            version: "0.2.0".to_string(),
            driver_changed: false,
            msi_size: 1,
            published_at: 0,
            notes: None,
        });
        state.phase = AppUpdatePhase::Applying;
        assert!(!state.wants_notification(None));
        assert_eq!(state.headline_ko(), "0.2.0 설치 중입니다");
        assert_eq!(state.policy(), AppUpdatePolicy::Auto);
    }

    #[test]
    fn the_phase_labels_are_korean_and_stable() {
        assert_eq!(AppUpdatePhase::Idle.name(), "idle");
        assert_eq!(AppUpdatePhase::UpToDate.label_ko(), "최신 버전");
        assert_eq!(AppUpdatePhase::Failed.label_ko(), "확인 실패");
        assert_eq!(HandoffState::Installing.name(), "installing");
        assert_eq!(
            ApplyDecision::NotifyOnly(NotifyReason::Policy).reason(),
            "policy_notify"
        );
        assert!(NotifyReason::DriverChanged.detail_ko().contains("드라이버"));
    }
}
