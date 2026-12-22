//! Program (MSI) auto-update inside the service: policy → check → verify → stage → hand-off.
//!
//! The verification itself lives in [`blackwall_intel::app_update`] (manifest, Ed25519, size,
//! SHA-256, version) and the policy and the hand-off marker in
//! [`blackwall_core::upgrade`]. This module is the part that only a service can do:
//!
//! 1. **Decide** — read the policy file, apply the owner's decision, and never move a byte
//!    when the answer is `off`.
//! 2. **Stage** — download into `%ProgramData%\BlackWall\Staging\app\<version>\`, whose ACL the
//!    installer already sets to SYSTEM + Administrators (full) and `Users` (read only).
//! 3. **Hand off** — write the hand-off marker *before* `msiexec` starts, so the decoy
//!    watchdog, the canary heal and the SCM ladder know that the service dying now is the
//!    installer's doing, and that `msiexec.exe` must not be frozen.
//! 4. **Reconcile** — on the next start, say in the log and in the state file whether the
//!    upgrade that was in flight actually landed (the installed version is the marker's
//!    `to_version`) or not (it is still `from_version`, i.e. the old version is intact).
//!
//! ## Why the installer is not run from the detection loop's thread
//!
//! `msiexec /i <msi> /qn /norestart` stops the service (the MSI's `ServiceControl Stop="both"
//! Wait="yes"`), replaces the binaries and starts the new service. Two things follow:
//!
//! * the launcher returns immediately (a spawned child, not a wait), because waiting would
//!   deadlock against the MSI waiting for our stop;
//! * the detection loop then leaves its `while` with `stop_reason=app_update_install` and the
//!   documented clean shutdown runs — which is what makes the SCM see an **orderly stop**
//!   rather than a crash, so its failure ladder does not restart the old binary underneath the
//!   installer (the restart-during-upgrade conflict this feature had to avoid).
//!
//! ## The supervisor (`--app-update-watch`)
//!
//! If the installer fails after stopping the service, nothing restarts it: the SCM's failure
//! actions only fire on an unclean exit. The service therefore starts a small watch process
//! before the installer runs. It waits for the hand-off window to pass; if the marker never
//! became `installed`, it records `failed`, appends to the audit log and starts the service
//! again with `sc start BlackWall` (Windows only). It never touches the service inside the
//! window, which is the one thing that would break the install.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use blackwall_core::upgrade::{
    active_handoff, save_policy, AppUpdatePhase, AppUpdatePolicy, AppUpdateState, AvailableRelease,
    HandoffRead, HandoffState, StagedRelease, UpgradeHandoff, HANDOFF_WINDOW_MS,
};
use blackwall_intel::app_update::{
    app_trust_key, seed_from_hex, sign_manifest, AppCheckOutcome, AppRelease, AppUpdater,
    StagedPackage,
};
use blackwall_intel::transport::TlsHttpTransport;
use blackwall_intel::{FsTransport, HttpTransport, IntelError};

use crate::logging::Logger;

/// Default release base (the `latest` release of this repository).
pub const DEFAULT_RELEASE_BASE: &str =
    "https://github.com/JaeHeonLEE-0829/BlackWall/releases/latest/download";
/// Where the packages are staged, below the BlackWall data directory.
pub const STAGING_SUBDIR: &str = "Staging";
/// How often the service looks for a new program version when it is running.
pub const DEFAULT_CHECK_INTERVAL_SECS: u64 = 6 * 60 * 60;
/// `msiexec.exe` on a 64-bit Windows install.
pub const MSIEXEC_PATH: &str = r"C:\Windows\System32\msiexec.exe";
/// Extra arguments the package is installed with.
///
/// `/qn` — no UI (there is no desktop in Session 0 and the user is not being asked);
/// `/norestart` — never reboot the machine on our own;
/// `/l*v` — a verbose MSI log beside the service log, which is what a failed upgrade is
/// diagnosed from.
pub const MSIEXEC_ARGS: [&str; 4] = ["/i", "/qn", "/norestart", "/l*v"];

/// Paths the program updater uses, all below one data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUpdatePaths {
    /// Data directory (`%ProgramData%\BlackWall`).
    pub data_dir: PathBuf,
}

impl AppUpdatePaths {
    /// Paths below `data_dir`.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
        }
    }

    /// Directory the packages are staged in.
    pub fn staging_root(&self) -> PathBuf {
        self.data_dir.join(STAGING_SUBDIR)
    }

    /// The hand-off marker.
    pub fn handoff(&self) -> PathBuf {
        blackwall_core::upgrade::handoff_path(&self.data_dir)
    }

    /// The state document the tray reads.
    pub fn state(&self) -> PathBuf {
        blackwall_core::upgrade::state_path(&self.data_dir)
    }

    /// The policy file.
    pub fn policy(&self) -> PathBuf {
        blackwall_core::upgrade::policy_path(&self.data_dir)
    }

    /// Audit log for upgrade decisions (append-only, one line per event).
    pub fn audit(&self) -> PathBuf {
        self.data_dir.join("logs").join("app-update.log")
    }

    /// MSI log the installer is told to write.
    pub fn msi_log(&self) -> PathBuf {
        self.data_dir.join("logs").join("app-update-msi.log")
    }
}

/// What one cycle did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CycleOutcome {
    /// The policy is `off`: nothing was fetched.
    Disabled,
    /// The service has no trust anchor (the owner has not run the setup helper yet).
    NoTrustKey,
    /// `304 Not Modified`.
    NotModified,
    /// The installed version is the latest.
    UpToDate {
        /// Version the release offered.
        latest: String,
    },
    /// A release is available and the user is being told (never installed).
    Announced {
        /// Version.
        version: String,
        /// Why it was not installed automatically.
        reason: &'static str,
        /// Whether the release changes the kernel driver.
        driver_changed: bool,
    },
    /// A package was verified and staged, and the installer was started.
    InstallerStarted {
        /// Version.
        version: String,
        /// Installer PID.
        pid: u32,
    },
    /// A package was verified and staged, but the installer was not started
    /// (`--app-update-check` without `--app-update-apply`).
    Staged {
        /// Version.
        version: String,
        /// Path of the package.
        path: PathBuf,
    },
    /// Something was refused or failed; the installed version is untouched.
    Failed {
        /// Why, for the log and the CLI.
        detail: String,
    },
}

impl CycleOutcome {
    /// Is the detection loop expected to stop so the installer can run?
    pub fn wants_stop(&self) -> bool {
        matches!(self, CycleOutcome::InstallerStarted { .. })
    }

    /// One-line summary for the log and the one-shot CLI.
    pub fn summary(&self) -> String {
        match self {
            CycleOutcome::Disabled => "policy=off".to_string(),
            CycleOutcome::NoTrustKey => "no_trust_key".to_string(),
            CycleOutcome::NotModified => "not_modified".to_string(),
            CycleOutcome::UpToDate { latest } => format!("up_to_date latest={latest}"),
            CycleOutcome::Announced {
                version,
                reason,
                driver_changed,
            } => format!(
                "announced version={version} reason={reason} driver_changed={driver_changed}"
            ),
            CycleOutcome::InstallerStarted { version, pid } => {
                format!("installer_started version={version} pid={pid}")
            }
            CycleOutcome::Staged { version, path } => {
                format!("staged version={version} path={}", path.display())
            }
            CycleOutcome::Failed { detail } => format!("failed detail={detail}"),
        }
    }

    /// Process exit code for the one-shot modes.
    pub fn exit_code(&self) -> u8 {
        match self {
            CycleOutcome::Failed { .. } | CycleOutcome::NoTrustKey => 1,
            _ => 0,
        }
    }
}

/// How far a cycle may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyMode {
    /// The policy decides: `auto` installs, `notify` only announces.
    PerPolicy,
    /// Download and verify, never start the installer (`--app-update-check`).
    StageOnly,
    /// The user answered a `notify` announcement: install this release.
    UserConfirmed,
}

/// Starts the installer. A seam, so the whole apply path is testable without Windows.
pub trait InstallerLauncher: Send + Sync {
    /// Hands `package` to the installer and returns its PID.
    fn launch(&self, package: &Path, log: &Path) -> Result<u32, String>;
}

/// The real launcher: `msiexec /i <msi> /qn /norestart /l*v <log>`.
#[derive(Debug, Clone)]
pub struct MsiexecLauncher {
    program: PathBuf,
}

impl Default for MsiexecLauncher {
    fn default() -> Self {
        Self::new()
    }
}

impl MsiexecLauncher {
    /// The installed `msiexec`.
    pub fn new() -> Self {
        Self {
            program: PathBuf::from(MSIEXEC_PATH),
        }
    }

    /// A different `msiexec` (a test, or a 32-bit install).
    pub fn with_program(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }

    /// Command line the launcher builds (printed by `--print-app-update`).
    pub fn command_line(package: &Path, log: &Path) -> String {
        format!(
            "{} {} \"{}\" /qn /norestart /l*v \"{}\"",
            MSIEXEC_PATH,
            MSIEXEC_ARGS[0],
            package.display(),
            log.display()
        )
    }

    fn spawn(&self, package: &Path, log: &Path) -> Result<u32, String> {
        if let Some(parent) = log.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let child = std::process::Command::new(&self.program)
            .arg("/i")
            .arg(package)
            .args(["/qn", "/norestart"])
            .arg("/l*v")
            .arg(log)
            .spawn()
            .map_err(|error| format!("cannot start {}: {error}", self.program.display()))?;
        Ok(child.id())
    }
}

impl InstallerLauncher for MsiexecLauncher {
    fn launch(&self, package: &Path, log: &Path) -> Result<u32, String> {
        self.spawn(package, log)
    }
}

/// Records what it was asked to install instead of installing it (tests, `--dry-run`).
#[derive(Debug, Default)]
pub struct RecordingLauncher {
    calls: Mutex<Vec<(PathBuf, PathBuf)>>,
    fail: bool,
}

impl RecordingLauncher {
    /// A launcher that succeeds and remembers its arguments.
    pub fn new() -> Self {
        Self::default()
    }

    /// A launcher that refuses (the "msiexec is missing" case).
    pub fn failing() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            fail: true,
        }
    }

    /// What it was asked to install.
    pub fn calls(&self) -> Vec<(PathBuf, PathBuf)> {
        self.calls.lock().expect("launcher poisoned").clone()
    }
}

impl InstallerLauncher for RecordingLauncher {
    fn launch(&self, package: &Path, log: &Path) -> Result<u32, String> {
        if self.fail {
            return Err("msiexec is missing".to_string());
        }
        self.calls
            .lock()
            .expect("launcher poisoned")
            .push((package.to_path_buf(), log.to_path_buf()));
        Ok(4_242)
    }
}

/// The service-side program updater.
pub struct AppUpdateService {
    paths: AppUpdatePaths,
    release_base: String,
    /// `None` = read the policy file.
    policy_override: Option<AppUpdatePolicy>,
    interval: Duration,
    current_version: String,
    /// `None` = the key compiled into this build ([`app_trust_key`]).
    ///
    /// The seam exists for tests and for a build whose key is supplied by a deployment
    /// wrapper; the shipped binary uses the compiled-in key, and a build with the placeholder
    /// still refuses every update.
    trust: Option<blackwall_intel::updater::TrustStore>,
    /// Tests only: behave as a build whose compiled-in key is still the placeholder.
    ///
    /// The repository's own key file stops being the placeholder once the owner has run the
    /// setup helper, so the refusal path cannot be reached through the compiled-in key alone.
    #[cfg(test)]
    placeholder_key: bool,
}

impl AppUpdateService {
    /// Builds the updater for one data directory.
    pub fn new(
        paths: AppUpdatePaths,
        release_base: impl Into<String>,
        policy_override: Option<AppUpdatePolicy>,
        interval: Duration,
    ) -> Self {
        Self {
            paths,
            release_base: release_base.into(),
            policy_override,
            interval,
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            trust: None,
            #[cfg(test)]
            placeholder_key: false,
        }
    }

    /// The builder the runtime uses.
    pub fn for_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        Self::new(
            AppUpdatePaths::new(data_dir),
            DEFAULT_RELEASE_BASE,
            None,
            Duration::from_secs(DEFAULT_CHECK_INTERVAL_SECS),
        )
    }

    /// Paths in use.
    pub fn paths(&self) -> &AppUpdatePaths {
        &self.paths
    }

    /// Release base in use.
    pub fn release_base(&self) -> &str {
        &self.release_base
    }

    /// How often the running service checks.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Installed version.
    pub fn current_version(&self) -> &str {
        &self.current_version
    }

    /// A different installed version (tests, and a check for a version being installed).
    pub fn with_current_version(mut self, version: impl Into<String>) -> Self {
        self.current_version = version.into();
        self
    }

    /// A different release base (a folder in a VM, a mirror).
    pub fn with_release_base(mut self, base: impl Into<String>) -> Self {
        self.release_base = base.into();
        self
    }

    /// A trust anchor other than the compiled-in key.
    pub fn with_trust(mut self, trust: blackwall_intel::updater::TrustStore) -> Self {
        self.trust = Some(trust);
        self
    }

    /// Tests only: a service that sees no trust key, as a build with the placeholder does.
    #[cfg(test)]
    fn with_placeholder_key(mut self) -> Self {
        self.trust = None;
        self.placeholder_key = true;
        self
    }

    /// The trust anchor that will be used.
    fn trust_anchor(&self) -> Result<blackwall_intel::updater::TrustStore, IntelError> {
        #[cfg(test)]
        if self.placeholder_key {
            return Err(IntelError::MissingTrustKey);
        }
        match &self.trust {
            Some(trust) => Ok(trust.clone()),
            None => app_trust_key(),
        }
    }

    /// The policy in force right now (override, then the file, then the default).
    pub fn policy(&self) -> AppUpdatePolicy {
        if let Some(policy) = self.policy_override {
            return policy;
        }
        blackwall_core::upgrade::load_policy(&self.paths.policy()).policy
    }

    /// Sets the policy persistently (the tray's settings row uses the file directly; this is
    /// for `--app-update-policy`).
    pub fn set_policy(&self, policy: AppUpdatePolicy) -> Result<(), String> {
        save_policy(&self.paths.policy(), policy)
            .map_err(|error| format!("cannot write {}: {error}", self.paths.policy().display()))
    }

    /// The current state document, if one was written.
    pub fn state(&self) -> Option<AppUpdateState> {
        AppUpdateState::read(&self.paths.state())
    }

    /// The hand-off marker, if one is in force.
    pub fn active_handoff(&self, now_ms: u64) -> Option<UpgradeHandoff> {
        active_handoff(&self.paths.handoff(), now_ms)
    }

    /// Audit line: append one `key=value` record to `logs/app-update.log`.
    ///
    /// The service log rotates; this file is the upgrade's own paper trail, small enough to
    /// never rotate (one line per check decision, a few hundred a year).
    fn audit(&self, logger: &Logger, event: &str, detail: &str, now_ms: u64) {
        let line = format!("{now_ms} event={event} {detail}\n");
        if let Some(parent) = self.paths.audit().parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.paths.audit())
        {
            use std::io::Write;
            let _ = file.write_all(line.as_bytes());
        }
        logger.info(event, &[("detail", detail.to_string())]);
    }

    /// Writes the state document the tray reads (failure to write is a log line, not an error:
    /// the update itself already succeeded or failed on its own terms).
    fn write_state(&self, state: &AppUpdateState, logger: &Logger) {
        if let Err(error) = state.write(&self.paths.state()) {
            logger.warn(
                "app_update_state_unwritable",
                &[
                    ("path", self.paths.state().display().to_string()),
                    ("detail", error.to_string()),
                ],
            );
        }
    }

    /// One cycle: check, decide, and (only when the policy allows) stage and install.
    ///
    /// `force_apply` is the user's answer to a `notify` announcement (the tray's "지금 설치"
    /// press, or `--app-update-apply`). It never overrides `off`: a policy the user set to
    /// `off` is not a question they want asked again.
    pub fn cycle(
        &self,
        now_ms: u64,
        mode: ApplyMode,
        launcher: &dyn InstallerLauncher,
        logger: &Logger,
    ) -> CycleOutcome {
        let policy = self.policy();
        if !policy.checks() {
            return CycleOutcome::Disabled;
        }
        let trust = match self.trust_anchor() {
            Ok(trust) => trust,
            Err(_) => {
                let state = AppUpdateState {
                    phase: AppUpdatePhase::Failed,
                    detail: Some(
                        "신뢰 키가 설정되지 않았습니다 (docs/RELEASE_SETUP.md)".to_string(),
                    ),
                    ..AppUpdateState::idle(policy, &self.current_version, now_ms)
                };
                self.write_state(&state, logger);
                self.audit(
                    logger,
                    "app_update_no_trust_key",
                    "the compiled-in program signing key is still the placeholder",
                    now_ms,
                );
                return CycleOutcome::NoTrustKey;
            }
        };

        let updater = self.updater(trust);
        let mut conditional = mode == ApplyMode::PerPolicy;
        // The remembered ETag says "the periodic check has nothing left to do for this
        // release", and that was decided under the policy the state file records. Under
        // another policy (or with no record at all) the same release has to be decided again:
        // a release announced under `notify` is exactly the one `auto` should now install.
        // Forgetting it here, rather than asking unconditionally once, keeps that true when
        // this very check fails and rewrites the state under the new policy.
        if conditional && self.state().map(|state| state.policy()) != Some(policy) {
            if let Err(error) = updater.forget() {
                logger.warn(
                    "app_update_etag_unremovable",
                    &[("detail", error.to_string())],
                );
                conditional = false;
            }
        }
        // Read before anything below can replace it: a failure state hides an announcement,
        // and the ETag remembered for that announcement would then answer every later
        // periodic check `304`, leaving the failure on screen and the release unseen. Only an
        // announcement is re-opened this way; a started installer stays the user's to retry.
        let announced = matches!(
            self.state().map(|state| state.phase),
            Some(AppUpdatePhase::Available)
        );
        let outcome = match updater.check_with(conditional) {
            Ok(outcome) => outcome,
            Err(error) => {
                if announced {
                    self.forget_etag(&updater, logger);
                }
                self.fail(logger, format!("check failed: {error}"), policy, now_ms);
                return CycleOutcome::Failed {
                    detail: error.to_string(),
                };
            }
        };

        let release = match outcome {
            AppCheckOutcome::NotModified { .. } => {
                // Nothing new, but the check itself succeeded, and "last checked" on the tray
                // reads this timestamp. Only the time moves: phase, release and detail stay.
                if let Some(mut state) = self.state() {
                    state.checked_at_ms = now_ms;
                    self.write_state(&state, logger);
                }
                return CycleOutcome::NotModified;
            }
            AppCheckOutcome::UpToDate { latest, .. } => {
                let state = AppUpdateState {
                    phase: AppUpdatePhase::UpToDate,
                    ..AppUpdateState::idle(policy, &self.current_version, now_ms)
                };
                self.write_state(&state, logger);
                self.audit(
                    logger,
                    "app_update_up_to_date",
                    &format!("running={} latest={latest}", self.current_version),
                    now_ms,
                );
                // A package staged by an older run is dead weight now.
                let _ = updater.prune_staging(None);
                return CycleOutcome::UpToDate { latest };
            }
            AppCheckOutcome::Available(release) => release,
        };

        let manifest = &release.manifest;
        let decision = policy.decision(manifest.driver_changed);
        // `StageOnly` never installs; otherwise the policy (or the user's answer) decides.
        let install = match mode {
            ApplyMode::StageOnly => false,
            ApplyMode::UserConfirmed => true,
            ApplyMode::PerPolicy => decision.auto(),
        };
        // Staging is a download into a SYSTEM-only folder, so it is harmless in itself; the
        // one-shot `--app-update-check` uses it to exercise the whole pipeline without ever
        // starting the installer.
        let stage = match mode {
            ApplyMode::PerPolicy => decision.auto(),
            ApplyMode::StageOnly | ApplyMode::UserConfirmed => true,
        };

        let available = AvailableRelease {
            version: manifest.version.clone(),
            driver_changed: manifest.driver_changed,
            msi_size: manifest.msi_size,
            published_at: manifest.published_at,
            notes: manifest.notes.clone(),
        };

        if !stage {
            let reason = decision.reason();
            let state = AppUpdateState {
                phase: AppUpdatePhase::Available,
                available: Some(available),
                detail: Some(reason.to_string()),
                ..AppUpdateState::idle(policy, &self.current_version, now_ms)
            };
            self.write_state(&state, logger);
            self.audit(
                logger,
                "app_update_available",
                &format!(
                    "version={} driver_changed={} reason={reason}",
                    manifest.version, manifest.driver_changed
                ),
                now_ms,
            );
            // Announced under this policy: nothing is left for the periodic check until the
            // manifest or the policy changes. The state file above carries the policy.
            self.remember(&updater, &release, logger);
            return CycleOutcome::Announced {
                version: manifest.version.clone(),
                reason,
                driver_changed: manifest.driver_changed,
            };
        }

        // The release is verified by `check`; the package is verified again as it is written
        // and once more immediately before the installer is started.
        let package = match updater.fetch_and_stage(&release) {
            Ok(package) => package,
            Err(error) => {
                if announced {
                    self.forget_etag(&updater, logger);
                }
                self.fail(logger, format!("stage failed: {error}"), policy, now_ms);
                return CycleOutcome::Failed {
                    detail: error.to_string(),
                };
            }
        };
        let staged = StagedRelease {
            version: package.version().to_string(),
            path: package.path().display().to_string(),
            sha256: package.sha256().to_string(),
            size: package.size(),
            staged_at_ms: now_ms,
        };
        let mut state = AppUpdateState {
            phase: AppUpdatePhase::Staged,
            available: Some(available),
            staged: Some(staged),
            ..AppUpdateState::idle(policy, &self.current_version, now_ms)
        };
        self.write_state(&state, logger);
        self.audit(
            logger,
            "app_update_staged",
            &format!(
                "version={} sha256={} size={} path={}",
                package.version(),
                package.sha256(),
                package.size(),
                package.path().display()
            ),
            now_ms,
        );

        if !install {
            return CycleOutcome::Staged {
                version: package.version().to_string(),
                path: package.path().to_path_buf(),
            };
        }

        match self.apply(&package, now_ms, launcher, logger) {
            Ok(pid) => {
                state.phase = AppUpdatePhase::Applying;
                self.write_state(&state, logger);
                // The installer is running: this release is not started a second time by a
                // periodic check, whether the install lands or not (a failed install is the
                // user's to retry with "지금 설치", which always asks unconditionally).
                self.remember(&updater, &release, logger);
                CycleOutcome::InstallerStarted {
                    version: package.version().to_string(),
                    pid,
                }
            }
            Err(detail) => {
                self.fail(logger, detail.clone(), policy, now_ms);
                CycleOutcome::Failed { detail }
            }
        }
    }

    /// Drops the remembered ETag, so the next periodic check decides the release again.
    fn forget_etag(&self, updater: &AppUpdater<Box<dyn HttpTransport>>, logger: &Logger) {
        if let Err(error) = updater.forget() {
            logger.warn(
                "app_update_etag_unremovable",
                &[("detail", error.to_string())],
            );
        }
    }

    /// Marks the release as dealt with, so the next periodic check can be a cheap `304`.
    ///
    /// Failing to write the ETag is a log line, not an error: the only cost is that the next
    /// periodic check fetches the manifest in full and decides the same release again.
    fn remember(
        &self,
        updater: &AppUpdater<Box<dyn HttpTransport>>,
        release: &AppRelease,
        logger: &Logger,
    ) {
        if let Err(error) = updater.remember(release) {
            logger.warn(
                "app_update_etag_unwritable",
                &[("detail", error.to_string())],
            );
        }
    }

    /// Writes the hand-off and starts the installer.
    ///
    /// Order matters: the marker exists **before** the first byte of the installer runs, so
    /// there is no instant in which the service could die unexplained.
    fn apply(
        &self,
        package: &StagedPackage,
        now_ms: u64,
        launcher: &dyn InstallerLauncher,
        logger: &Logger,
    ) -> Result<u32, String> {
        package.verify().map_err(|error| {
            format!("the staged package changed before the installer started: {error}")
        })?;
        let marker = UpgradeHandoff::preparing(
            &self.current_version,
            package.version(),
            package.path(),
            package.sha256(),
            now_ms,
        );
        marker
            .write(&self.paths.handoff())
            .map_err(|error| format!("cannot write the hand-off marker: {error}"))?;
        self.audit(logger, "app_upgrade_handoff", &marker.describe(), now_ms);

        match launcher.launch(package.path(), &self.paths.msi_log()) {
            Ok(pid) => {
                let installing = marker.with_launcher_pid(pid);
                if let Err(error) = installing.write(&self.paths.handoff()) {
                    // The marker is already in force as `preparing`; the PID is cosmetic.
                    logger.warn(
                        "app_upgrade_handoff_rewrite_failed",
                        &[("detail", error.to_string())],
                    );
                }
                self.audit(
                    logger,
                    "app_upgrade_installer_started",
                    &format!(
                        "version={} pid={pid} cmd={}",
                        package.version(),
                        MsiexecLauncher::command_line(package.path(), &self.paths.msi_log())
                    ),
                    now_ms,
                );
                Ok(pid)
            }
            Err(detail) => {
                let failed = marker
                    .clone()
                    .finished(HandoffState::Failed, detail.clone(), now_ms);
                let _ = failed.write(&self.paths.handoff());
                self.audit(
                    logger,
                    "app_upgrade_installer_failed",
                    &format!("detail={detail}"),
                    now_ms,
                );
                Err(format!("cannot start the installer: {detail}"))
            }
        }
    }

    /// Records a refusal/failure in the state file and the audit log.
    fn fail(&self, logger: &Logger, detail: String, policy: AppUpdatePolicy, now_ms: u64) {
        let state = AppUpdateState {
            phase: AppUpdatePhase::Failed,
            detail: Some(detail.clone()),
            ..AppUpdateState::idle(policy, &self.current_version, now_ms)
        };
        self.write_state(&state, logger);
        self.audit(
            logger,
            "app_update_failed",
            &format!("detail={detail}"),
            now_ms,
        );
    }

    /// Builds a verified updater for the configured release base.
    fn updater(
        &self,
        trust: blackwall_intel::updater::TrustStore,
    ) -> AppUpdater<Box<dyn HttpTransport>> {
        AppUpdater::new(
            transport_for(&self.release_base),
            trust,
            self.release_base.clone(),
            self.paths.staging_root(),
            self.current_version.clone(),
        )
    }

    /// Reconciles the hand-off left by the previous run. Called once at start-up.
    pub fn reconcile_startup(&self, now_ms: u64, logger: &Logger) -> StartupReconcile {
        let path = self.paths.handoff();
        let read = UpgradeHandoff::read(&path);
        let handoff = match read {
            HandoffRead::Missing => return StartupReconcile::None,
            HandoffRead::Unusable(reason) => {
                self.audit(
                    logger,
                    "app_upgrade_marker_unusable",
                    &format!("reason={reason} path={}", path.display()),
                    now_ms,
                );
                let _ = UpgradeHandoff::clear(&path);
                return StartupReconcile::Unusable { reason };
            }
            HandoffRead::Present(handoff) => *handoff,
        };

        match handoff.state {
            HandoffState::Installed => {
                // Written by an earlier start of this very version.
                let _ = UpgradeHandoff::clear(&path);
                StartupReconcile::Installed {
                    version: handoff.to_version,
                }
            }
            HandoffState::Failed => {
                let _ = UpgradeHandoff::clear(&path);
                let detail = handoff
                    .detail
                    .unwrap_or_else(|| "installer failed".to_string());
                // Recorded by the supervisor, not by this service: the state the tray reads
                // still says the installer is running, and no later check rewrites it.
                if matches!(
                    self.state().map(|state| state.phase),
                    Some(AppUpdatePhase::Applying)
                ) {
                    self.fail(logger, detail.clone(), self.policy(), now_ms);
                }
                StartupReconcile::Failed { detail }
            }
            HandoffState::Installing | HandoffState::Preparing => {
                if handoff.to_version == self.current_version {
                    // The upgrade landed: this process *is* the new version.
                    let installed = handoff.clone().finished(
                        HandoffState::Installed,
                        "new version started",
                        now_ms,
                    );
                    let _ = installed.write(&path);
                    self.audit(
                        logger,
                        "app_upgrade_installed",
                        &format!(
                            "from={} to={} msi={}",
                            handoff.from_version, handoff.to_version, handoff.msi_path
                        ),
                        now_ms,
                    );
                    // A package for this version is dead weight; the verified copy that was
                    // installed is the one the MSI already consumed.
                    if let Ok(trust) = self.trust_anchor() {
                        let _ = self
                            .updater(trust)
                            .prune_staging(Some(&self.current_version));
                    }
                    let _ = UpgradeHandoff::clear(&path);
                    let state = AppUpdateState {
                        phase: AppUpdatePhase::UpToDate,
                        ..AppUpdateState::idle(self.policy(), &self.current_version, now_ms)
                    };
                    self.write_state(&state, logger);
                    StartupReconcile::Installed {
                        version: handoff.to_version,
                    }
                } else {
                    // The old version came back: the installer did not finish. The package is
                    // kept for the audit trail, the hand-off says so, protection is intact.
                    self.audit(
                        logger,
                        "app_upgrade_incomplete",
                        &format!(
                            "wanted={} running={} started_at_ms={} detail={}",
                            handoff.to_version,
                            self.current_version,
                            handoff.started_at_ms,
                            handoff.detail.clone().unwrap_or_else(|| "-".to_string())
                        ),
                        now_ms,
                    );
                    let wanted = handoff.to_version.clone();
                    let failed = handoff.finished(
                        HandoffState::Failed,
                        format!(
                            "the installer did not complete; running {} (wanted {wanted})",
                            self.current_version
                        ),
                        now_ms,
                    );
                    let _ = failed.write(&path);
                    self.fail(
                        logger,
                        format!(
                            "이전 설치가 완료되지 않았습니다 (실행 중 {}, 목표 {})",
                            self.current_version, failed.to_version
                        ),
                        self.policy(),
                        now_ms,
                    );
                    StartupReconcile::Incomplete {
                        wanted: failed.to_version.clone(),
                        running: self.current_version.clone(),
                    }
                }
            }
        }
    }
}

/// What start-up found in the hand-off marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupReconcile {
    /// No upgrade in flight.
    None,
    /// The previous upgrade landed (or had already been recorded).
    Installed {
        /// Version that landed.
        version: String,
    },
    /// The installer failed; the old version is running.
    Failed {
        /// Why.
        detail: String,
    },
    /// The installer never finished; the old version is running.
    Incomplete {
        /// Version that was being installed.
        wanted: String,
        /// Version that is running.
        running: String,
    },
    /// The marker was not readable and was removed (logged as tampering).
    Unusable {
        /// Why it could not be used.
        reason: String,
    },
}

impl StartupReconcile {
    /// One-line log summary.
    pub fn summary(&self) -> String {
        match self {
            StartupReconcile::None => "none".to_string(),
            StartupReconcile::Installed { version } => format!("installed={version}"),
            StartupReconcile::Failed { detail } => format!("failed detail={detail}"),
            StartupReconcile::Incomplete { wanted, running } => {
                format!("incomplete wanted={wanted} running={running}")
            }
            StartupReconcile::Unusable { reason } => format!("unusable reason={reason}"),
        }
    }
}

/// Chooses the transport for a release base.
///
/// A base with a URL scheme is fetched over WinHTTP/Schannel (the real path); anything else is
/// a **folder**, which is what makes the whole pipeline runnable in a VM with no network — the
/// reason [`FsTransport`] exists. This is the same switch the rule-set updater would need, and
/// keeping it here means a test can point the service at a temp folder.
pub fn transport_for(release_base: &str) -> Box<dyn HttpTransport> {
    if release_base.contains("://") {
        Box::new(TlsHttpTransport::new())
    } else {
        let path = release_base.strip_prefix("file://").unwrap_or(release_base);
        Box::new(FsTransport::new(path))
    }
}

/// The supervisor a started installer leaves behind (`--app-update-watch`).
///
/// It replaces the one thing the SCM cannot do for us. A service stopped by an installer is a
/// **clean** stop, and the SCM's failure ladder only fires on an unclean one; if the installer
/// then fails (rollback, disk full, a cancelled UAC on a per-machine install), nothing brings
/// protection back. The supervisor waits for the declared window to pass and, when the marker
/// still has not become `installed`, starts the service and records the failure.
pub struct InstallSupervisor<'a> {
    paths: AppUpdatePaths,
    logger: &'a Logger,
    /// How long after `started_at_ms` the marker stops counting (defaults to its own expiry).
    grace: Option<Duration>,
}

impl<'a> InstallSupervisor<'a> {
    /// A supervisor for one data directory.
    pub fn new(paths: AppUpdatePaths, logger: &'a Logger) -> Self {
        Self {
            paths,
            logger,
            grace: None,
        }
    }

    /// Overrides the wait (tests use a millisecond-scale window).
    pub fn with_grace(mut self, grace: Duration) -> Self {
        self.grace = Some(grace);
        self
    }

    /// Waits, then reports. `start_service` is the OS seam (`sc start BlackWall`).
    ///
    /// Returns what it did, never panics: the process is a safety net, and a safety net that
    /// throws is worse than none.
    pub fn run<F>(&self, start_service: F) -> SupervisorOutcome
    where
        F: Fn() -> Result<(), String>,
    {
        let deadline = self.deadline_ms();
        loop {
            match UpgradeHandoff::read(&self.paths.handoff()) {
                HandoffRead::Missing => return SupervisorOutcome::NothingToWatch,
                HandoffRead::Present(handoff) => {
                    if handoff.state == HandoffState::Installed {
                        self.logger.info(
                            "app_upgrade_supervisor_done",
                            &[("detail", handoff.describe())],
                        );
                        return SupervisorOutcome::Installed {
                            version: handoff.to_version,
                        };
                    }
                    if handoff.state == HandoffState::Failed {
                        return SupervisorOutcome::AlreadyFailed {
                            detail: handoff.detail.unwrap_or_default(),
                        };
                    }
                    let now = now_ms();
                    if now >= deadline.min(handoff.expires_at_ms) {
                        // The window is over and the installer never finished.
                        let failed = handoff.clone().finished(
                            HandoffState::Failed,
                            "installer did not finish in time",
                            now,
                        );
                        let _ = failed.write(&self.paths.handoff());
                        self.logger.warn(
                            "app_upgrade_supervisor_timeout",
                            &[("detail", failed.describe())],
                        );
                        return match start_service() {
                            Ok(()) => SupervisorOutcome::Restarted {
                                version: handoff.to_version,
                            },
                            Err(detail) => SupervisorOutcome::RestartFailed {
                                version: handoff.to_version,
                                detail,
                            },
                        };
                    }
                    let remaining = deadline.min(handoff.expires_at_ms).saturating_sub(now);
                    std::thread::sleep(Duration::from_millis(remaining.clamp(100, 5_000)));
                }
                HandoffRead::Unusable(reason) => return SupervisorOutcome::Unusable { reason },
            }
        }
    }

    fn deadline_ms(&self) -> u64 {
        let start = match UpgradeHandoff::read(&self.paths.handoff()) {
            HandoffRead::Present(handoff) => handoff.started_at_ms,
            _ => now_ms(),
        };
        let window = self
            .grace
            .map(|grace| grace.as_millis() as u64)
            .unwrap_or(HANDOFF_WINDOW_MS);
        start.saturating_add(window)
    }
}

/// What the supervisor did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorOutcome {
    /// There was no marker: nothing to watch.
    NothingToWatch,
    /// The installer finished.
    Installed {
        /// Version that landed.
        version: String,
    },
    /// The installer had already recorded a failure.
    AlreadyFailed {
        /// Why.
        detail: String,
    },
    /// The window expired; the service was started again.
    Restarted {
        /// Version that was being installed.
        version: String,
    },
    /// The window expired and the service could not be started.
    RestartFailed {
        /// Version that was being installed.
        version: String,
        /// Why the start failed.
        detail: String,
    },
    /// The marker could not be used.
    Unusable {
        /// Why.
        reason: String,
    },
}

impl SupervisorOutcome {
    /// One-line summary for the log.
    pub fn summary(&self) -> String {
        match self {
            SupervisorOutcome::NothingToWatch => "nothing_to_watch".to_string(),
            SupervisorOutcome::Installed { version } => format!("installed={version}"),
            SupervisorOutcome::AlreadyFailed { detail } => {
                format!("already_failed detail={detail}")
            }
            SupervisorOutcome::Restarted { version } => format!("restarted wanted={version}"),
            SupervisorOutcome::RestartFailed { version, detail } => {
                format!("restart_failed wanted={version} detail={detail}")
            }
            SupervisorOutcome::Unusable { reason } => format!("unusable reason={reason}"),
        }
    }
}

/// A freshly generated signing key pair, on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMaterial {
    /// File with the 32-byte seed (hex). Never commit, never log.
    pub seed_file: PathBuf,
    /// The public key, as it goes into `app_update_pubkey.txt`.
    pub public_key_hex: String,
    /// Same value in a file, for a script to `cat` into the repo.
    pub public_key_file: PathBuf,
}

/// Generates an Ed25519 key pair for program signing (`--app-update-keygen`).
///
/// The seed is written with owner-only permissions and printed **nowhere**: the whole point of
/// the GitHub Environment secret is that the private key reaches the runner and nothing else.
pub fn generate_key_pair(dir: &Path) -> Result<KeyMaterial, String> {
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;

    std::fs::create_dir_all(dir).map_err(|error| format!("cannot create the folder: {error}"))?;
    let signing = SigningKey::generate(&mut OsRng);
    let seed = signing.to_bytes();
    let public_key_hex = blackwall_intel::hex_encode(signing.verifying_key().as_bytes());
    let seed_file = dir.join("app-update-signing-key.seed");
    let public_key_file = dir.join("app-update-pubkey.txt");
    std::fs::write(&seed_file, blackwall_intel::hex_encode(&seed))
        .map_err(|error| format!("cannot write the seed: {error}"))?;
    restrict_secret(&seed_file)?;
    std::fs::write(
        &public_key_file,
        format!("# BlackWall 프로그램 업데이트 공개키 (Ed25519)\n{public_key_hex}\n"),
    )
    .map_err(|error| format!("cannot write the public key: {error}"))?;
    Ok(KeyMaterial {
        seed_file,
        public_key_hex,
        public_key_file,
    })
}

#[cfg(unix)]
fn restrict_secret(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("cannot restrict the seed file: {error}"))
}

#[cfg(not(unix))]
fn restrict_secret(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Signs a manifest file (`--app-update-sign`), writing `<manifest>.sig` unless told otherwise.
pub fn sign_manifest_file(
    manifest: &Path,
    seed_file: &Path,
    signature_out: Option<&Path>,
) -> Result<PathBuf, String> {
    let seed_text = std::fs::read_to_string(seed_file)
        .map_err(|error| format!("cannot read {}: {error}", seed_file.display()))?;
    let seed = seed_from_hex(&seed_text)
        .ok_or_else(|| format!("{} is not a 32-byte hex Ed25519 seed", seed_file.display()))?;
    let body = std::fs::read(manifest)
        .map_err(|error| format!("cannot read {}: {error}", manifest.display()))?;
    let signature = sign_manifest(&seed, &body);
    let out = match signature_out {
        Some(path) => path.to_path_buf(),
        None => PathBuf::from(format!("{}.sig", manifest.display())),
    };
    std::fs::write(&out, format!("{signature}\n"))
        .map_err(|error| format!("cannot write {}: {error}", out.display()))?;
    Ok(out)
}

/// Verifies a manifest signature with a hex public key (`--app-update-verify`).
pub fn verify_signature(
    manifest: &Path,
    signature: &Path,
    public_key_hex: &str,
) -> Result<(), String> {
    let trust = blackwall_intel::updater::TrustStore::from_hex(public_key_hex.trim())
        .map_err(|error| format!("not a valid Ed25519 public key: {error}"))?;
    let body = std::fs::read(manifest)
        .map_err(|error| format!("cannot read {}: {error}", manifest.display()))?;
    let signature = std::fs::read_to_string(signature)
        .map_err(|error| format!("cannot read {}: {error}", signature.display()))?;
    trust
        .verify(&body, &signature)
        .map_err(|error| format!("signature does not verify: {error}"))
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// Runs `sc start <name>` (Windows); on other hosts it reports that it cannot.
pub fn start_service(service: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        let status = std::process::Command::new("sc.exe")
            .args(["start", service])
            .status()
            .map_err(|error| format!("cannot run sc.exe: {error}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("sc start {service} exited with {status}"))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = service;
        Err("service control is Windows-only".to_string())
    }
}

/// Waits for `pid` to exit, up to `timeout` (the supervisor is started *by* the service, so it
/// must not act while the service is still the one holding the instance lock).
#[allow(dead_code)]
pub fn wait_for_exit(pid: u32, timeout: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < timeout {
        if !process_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    !process_alive(pid)
}

#[cfg(windows)]
#[allow(dead_code)]
fn process_alive(pid: u32) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return false;
    }
    // SAFETY: `OpenProcess` only reads the process; the handle is closed here.
    unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(handle) => {
                let waited = WaitForSingleObject(handle, 0);
                let _ = CloseHandle(handle);
                waited == windows::Win32::Foundation::WAIT_TIMEOUT
            }
            Err(_) => false,
        }
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
fn process_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// Starts an arbitrary program instead of `msiexec` (the `--app-update-launcher` test hook).
///
/// It exists so the *whole* apply path can be exercised in a VM that has no signed MSI and no
/// product to install: a two-line stub that records its argument proves that the package the
/// launcher receives is the verified one. It is never used by the service itself.
#[derive(Debug, Clone)]
pub struct ProgramLauncher {
    program: PathBuf,
}

impl ProgramLauncher {
    /// Wraps `program`.
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

impl InstallerLauncher for ProgramLauncher {
    fn launch(&self, package: &Path, _log: &Path) -> Result<u32, String> {
        let child = std::process::Command::new(&self.program)
            .arg(package)
            .spawn()
            .map_err(|error| format!("cannot start {}: {error}", self.program.display()))?;
        Ok(child.id())
    }
}

/// Starts the upgrade supervisor as a detached child of this process.
///
/// It must outlive the service: the service is stopped *by* the installer it just started, so
/// whoever is going to notice a failed install has to be a different process. `DETACHED_PROCESS`
/// is what keeps it out of the service's console/job when the SCM tears the service down.
pub fn spawn_supervisor(data_dir: &Path) -> Result<u32, String> {
    let exe =
        std::env::current_exe().map_err(|error| format!("cannot find this executable: {error}"))?;
    let mut command = std::process::Command::new(exe);
    command
        .arg("--app-update-watch")
        .arg("--app-update-data-dir")
        .arg(data_dir);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        /// `DETACHED_PROCESS`: no console, not part of the service's console session.
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        command.creation_flags(DETACHED_PROCESS);
    }
    command
        .spawn()
        .map(|child| child.id())
        .map_err(|error| format!("cannot start the upgrade supervisor: {error}"))
}

/// Runs one of the `--app-update-*` one-shot modes. `None` when the command line is neither.
///
/// Kept out of `main.rs` so the modes are testable directly, and so `main.rs` only decides
/// *when* they run.
pub fn run_cli(options: &crate::cli::CliOptions) -> Option<u8> {
    if let Some(dir) = &options.app_update_keygen {
        return Some(match generate_key_pair(dir) {
            Ok(material) => {
                println!(
                    "[app-update] keygen dir={} public_key={}",
                    dir.display(),
                    material.public_key_hex
                );
                println!(
                    "[app-update] seed_file={} (add this to the release environment secret; never commit it)",
                    material.seed_file.display()
                );
                println!(
                    "[app-update] pubkey_file={} (copy its second line into crates/blackwall-intel/app_update_pubkey.txt)",
                    material.public_key_file.display()
                );
                0
            }
            Err(detail) => {
                eprintln!("[app-update] keygen failed: {detail}");
                1
            }
        });
    }

    if let Some(manifest) = &options.app_update_sign {
        let Some(seed) = options.app_update_sign_key.as_deref() else {
            eprintln!("[app-update] --app-update-sign needs --app-update-sign-key <SEED_FILE>");
            return Some(2);
        };
        return Some(
            match sign_manifest_file(manifest, seed, options.app_update_sign_out.as_deref()) {
                Ok(path) => {
                    println!(
                        "[app-update] signed manifest={} signature={}",
                        manifest.display(),
                        path.display()
                    );
                    0
                }
                Err(detail) => {
                    eprintln!("[app-update] sign failed: {detail}");
                    1
                }
            },
        );
    }

    if let Some(manifest) = &options.app_update_verify {
        let signature = options
            .app_update_signature
            .clone()
            .unwrap_or_else(|| PathBuf::from(format!("{}.sig", manifest.display())));
        let key = match &options.app_update_public_key {
            Some(key) => Some(key.clone()),
            None => app_trust_key().ok().map(|trust| trust.public_key_hex()),
        };
        let Some(key) = key else {
            eprintln!("[app-update] no trust key: pass --app-update-public-key <HEX> or set app_update_pubkey.txt");
            return Some(2);
        };
        return Some(match verify_signature(manifest, &signature, &key) {
            Ok(()) => {
                println!(
                    "[app-update] signature ok manifest={} signature={} key={key}",
                    manifest.display(),
                    signature.display()
                );
                0
            }
            Err(detail) => {
                eprintln!("[app-update] verify failed: {detail}");
                1
            }
        });
    }

    if options.app_update_watch {
        let data_dir = options
            .app_update_data_dir
            .clone()
            .unwrap_or_else(|| crate::config::data_dir_from(options));
        let logger = cli_logger(options);
        let service_name = "BlackWall";
        let supervisor = InstallSupervisor::new(AppUpdatePaths::new(data_dir.clone()), &logger);
        let outcome = supervisor.run(|| start_service(service_name));
        println!(
            "[app-update] watch data_dir={} outcome={}",
            data_dir.display(),
            outcome.summary()
        );
        return Some(match outcome {
            SupervisorOutcome::RestartFailed { .. } => 1,
            _ => 0,
        });
    }

    // `--app-update-policy` on its own writes the policy file (the tray does this through an
    // elevated child). With `--app-update-check` it is an override for that run instead.
    if let Some(policy) = options.app_update_policy {
        if !options.app_update_check {
            let data_dir = options
                .app_update_data_dir
                .clone()
                .unwrap_or_else(|| crate::config::data_dir_from(options));
            let service = AppUpdateService::new(
                AppUpdatePaths::new(data_dir.clone()),
                DEFAULT_RELEASE_BASE,
                None,
                Duration::from_secs(DEFAULT_CHECK_INTERVAL_SECS),
            );
            return Some(match service.set_policy(policy) {
                Ok(()) => {
                    println!(
                        "[app-update] policy={} data_dir={} path={}",
                        policy,
                        data_dir.display(),
                        service.paths().policy().display()
                    );
                    0
                }
                Err(detail) => {
                    eprintln!("[app-update] cannot write the policy: {detail}");
                    1
                }
            });
        }
    }

    if options.app_update_check {
        let data_dir = options
            .app_update_data_dir
            .clone()
            .unwrap_or_else(|| crate::config::data_dir_from(options));
        let base = options
            .app_update_url
            .clone()
            .unwrap_or_else(|| DEFAULT_RELEASE_BASE.to_string());
        let interval = Duration::from_secs(
            options
                .app_update_interval_secs
                .unwrap_or(DEFAULT_CHECK_INTERVAL_SECS),
        );
        let mut service = AppUpdateService::new(
            AppUpdatePaths::new(data_dir.clone()),
            base.clone(),
            options.app_update_policy,
            interval,
        );
        // A key other than the compiled-in one: used by the VM E2E (a throw-away key pair) and
        // by anyone testing a build before its key is baked in.
        if let Some(key) = &options.app_update_public_key {
            match blackwall_intel::updater::TrustStore::from_hex(key.trim()) {
                Ok(trust) => service = service.with_trust(trust),
                Err(error) => {
                    eprintln!("[app-update] --app-update-public-key is not a key: {error}");
                    return Some(2);
                }
            }
        }
        let logger = cli_logger(options);
        let mode = if options.app_update_apply {
            ApplyMode::UserConfirmed
        } else {
            ApplyMode::StageOnly
        };
        let outcome = match options.app_update_launcher.as_deref() {
            Some(program) => service.cycle(now_ms(), mode, &ProgramLauncher::new(program), &logger),
            None => service.cycle(now_ms(), mode, &MsiexecLauncher::new(), &logger),
        };
        println!(
            "[app-update] data_dir={} base={} policy={} {}",
            data_dir.display(),
            base,
            service.policy(),
            outcome.summary()
        );
        if options.json {
            if let Some(state) = service.state() {
                println!("{}", state.to_json());
            }
        } else if let Some(state) = service.state() {
            println!("[app-update] {}", state.headline_ko());
        }
        return Some(outcome.exit_code());
    }

    None
}

/// Console logger for the one-shot modes (the file log, when one is configured).
fn cli_logger(options: &crate::cli::CliOptions) -> Logger {
    Logger::new(options.log_file.clone(), options.verbose)
        .unwrap_or_else(|_| Logger::stdout(options.verbose))
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_intel::app_update::{public_key_for, APP_MANIFEST_NAME, APP_SIGNATURE_NAME};
    use blackwall_intel::updater::TrustStore;
    use blackwall_intel::FsTransport;
    use sha2::{Digest, Sha256};

    const BASE: &str = "https://github.com/JaeHeonLEE-0829/BlackWall/releases/latest/download";
    const SEED: [u8; 32] = [3u8; 32];

    fn scratch(name: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_appupdate_{name}_{}_{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn logger() -> Logger {
        Logger::new(None, false).expect("logger")
    }

    fn msi_bytes(fill: u8) -> Vec<u8> {
        vec![fill; 96 * 1024]
    }

    fn sha256(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        blackwall_intel::hex_encode(&hasher.finalize())
    }

    fn manifest_json(version: &str, driver_changed: bool, msi: &[u8]) -> Vec<u8> {
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": 1,
            "version": version,
            "msi_filename": "BlackWall-Setup-x64.msi",
            "msi_sha256": sha256(msi),
            "msi_size": msi.len(),
            "driver_changed": driver_changed,
            "published_at": 1_799_000_000,
        }))
        .expect("manifest json")
    }

    /// A temp data directory + a local "release server", wired into a service.
    ///
    /// The trust key is injected: the repository's compiled-in key is the placeholder until
    /// the owner runs the setup helper and the owner's public key afterwards, and no test may
    /// depend on the owner's private key. The placeholder path has its own test
    /// (`the_placeholder_key_stops_the_cycle_before_any_traffic`), which forces that state.
    struct Fixture {
        dir: PathBuf,
        service: AppUpdateService,
    }

    impl Fixture {
        fn new(name: &str, policy: AppUpdatePolicy) -> Self {
            let dir = scratch(name);
            std::fs::create_dir_all(dir.join("server")).expect("server dir");
            let service = service_with_trust(&dir, Some(policy));
            Self { dir, service }
        }

        fn publish(&self, version: &str, driver_changed: bool, msi: &[u8]) {
            publish(
                &self.dir.join("server"),
                version,
                driver_changed,
                msi,
                &SEED,
            );
        }

        fn cycle(&self, mode: ApplyMode, launcher: &dyn InstallerLauncher) -> CycleOutcome {
            self.service.cycle(now_ms(), mode, launcher, &logger())
        }
    }

    fn service_with_trust(dir: &Path, policy: Option<AppUpdatePolicy>) -> AppUpdateService {
        AppUpdateService::new(
            AppUpdatePaths::new(dir),
            dir.join("server").display().to_string(),
            policy,
            Duration::from_secs(60),
        )
        .with_current_version("0.1.0")
        .with_trust(TrustStore::from_hex(&public_key_for(&SEED)).expect("trust"))
    }

    fn publish(server: &Path, version: &str, driver_changed: bool, msi: &[u8], seed: &[u8; 32]) {
        let transport = FsTransport::new(server);
        // The same base string the service will request: `FsTransport` keys its files by URL,
        // so a folder-based release server must be published under the folder path.
        let base = server.display().to_string();
        let manifest = manifest_json(version, driver_changed, msi);
        let signature = sign_bytes(seed, &manifest);
        // A real release host sends an ETag; the conditional path is only testable with one.
        transport
            .publish(
                &format!("{base}/{APP_MANIFEST_NAME}"),
                Some("\"app-r1\""),
                &manifest,
            )
            .expect("publish manifest");
        transport
            .publish(
                &format!("{base}/{APP_SIGNATURE_NAME}"),
                None,
                signature.as_bytes(),
            )
            .expect("publish signature");
        transport
            .publish(&format!("{base}/BlackWall-Setup-x64.msi"), None, msi)
            .expect("publish msi");
    }

    use blackwall_intel::app_update::sign_manifest as sign_bytes;

    #[test]
    fn a_verified_release_is_staged_and_the_installer_is_started_under_auto() {
        let fixture = Fixture::new("auto_install", AppUpdatePolicy::Auto);
        let msi = msi_bytes(0x41);
        fixture.publish("0.2.0", false, &msi);
        let launcher = RecordingLauncher::new();

        let outcome = fixture.cycle(ApplyMode::PerPolicy, &launcher);
        match &outcome {
            CycleOutcome::InstallerStarted { version, pid } => {
                assert_eq!(version, "0.2.0");
                assert_eq!(*pid, 4_242);
            }
            other => panic!("expected an install, got {other:?}"),
        }
        assert!(outcome.wants_stop());

        // The installer was given the staged package inside the protected staging folder.
        let calls = launcher.calls();
        assert_eq!(calls.len(), 1);
        let (package, log) = &calls[0];
        // Both separators: the tray/service run on Windows, this test on either host.
        assert!(package
            .to_string_lossy()
            .replace('\\', "/")
            .contains("Staging/app/0.2.0"));
        assert!(package.is_file());
        assert!(log.to_string_lossy().contains("app-update-msi.log"));

        // The hand-off is in force, names the launcher, and excuses the installer.
        let marker = fixture
            .service
            .active_handoff(now_ms())
            .expect("hand-off in force");
        assert_eq!(marker.state, HandoffState::Installing);
        assert_eq!(marker.to_version, "0.2.0");
        assert_eq!(marker.launcher_pid, Some(4_242));
        assert!(marker.suppresses_restart(now_ms()));
        assert!(marker.exempts_image(Path::new(r"C:\Windows\System32\msiexec.exe"), now_ms()));

        // State and audit trail.
        let state = fixture.service.state().expect("state");
        assert_eq!(state.phase, AppUpdatePhase::Applying);
        assert!(fixture.dir.join("logs/app-update.log").is_file());
    }

    #[test]
    fn notify_announces_the_release_and_downloads_nothing() {
        let fixture = Fixture::new("notify", AppUpdatePolicy::Notify);
        let msi = msi_bytes(0x41);
        fixture.publish("0.2.0", false, &msi);
        let launcher = RecordingLauncher::new();

        match fixture.cycle(ApplyMode::PerPolicy, &launcher) {
            CycleOutcome::Announced {
                version,
                reason,
                driver_changed,
            } => {
                assert_eq!(version, "0.2.0");
                assert_eq!(reason, "policy_notify");
                assert!(!driver_changed);
            }
            other => panic!("expected an announcement, got {other:?}"),
        }
        assert!(launcher.calls().is_empty());
        // No package was downloaded, so there is no staging folder for this release.
        assert!(!fixture.dir.join("Staging/app/0.2.0").exists());
        assert!(!fixture.service.paths().handoff().exists());

        let state = fixture.service.state().expect("state");
        assert_eq!(state.phase, AppUpdatePhase::Available);
        let release = state.available.clone().expect("release");
        assert_eq!(release.version, "0.2.0");
        assert_eq!(release.msi_size, msi.len() as u64);
        assert!(state.wants_notification(None));
        assert!(state.headline_ko().contains("새 버전 0.2.0"));
    }

    #[test]
    fn auto_still_only_announces_a_driver_change() {
        let fixture = Fixture::new("auto_driver", AppUpdatePolicy::Auto);
        fixture.publish("0.3.0", true, &msi_bytes(0x42));
        let launcher = RecordingLauncher::new();
        match fixture.cycle(ApplyMode::PerPolicy, &launcher) {
            CycleOutcome::Announced {
                reason,
                driver_changed,
                ..
            } => {
                assert_eq!(reason, "driver_changed");
                assert!(driver_changed);
            }
            other => panic!("expected an announcement, got {other:?}"),
        }
        assert!(launcher.calls().is_empty());
        assert!(!fixture.service.paths().handoff().exists());
    }

    #[test]
    fn the_users_answer_installs_a_release_that_was_only_announced() {
        let fixture = Fixture::new("confirm", AppUpdatePolicy::Notify);
        fixture.publish("0.2.0", false, &msi_bytes(0x41));
        let launcher = RecordingLauncher::new();
        assert!(matches!(
            fixture.cycle(ApplyMode::PerPolicy, &launcher),
            CycleOutcome::Announced { .. }
        ));
        // The same release, now with the user's answer.
        assert!(matches!(
            fixture.cycle(ApplyMode::UserConfirmed, &launcher),
            CycleOutcome::InstallerStarted { .. }
        ));
        assert_eq!(launcher.calls().len(), 1);
    }

    #[test]
    fn a_check_only_run_stages_and_never_installs() {
        let fixture = Fixture::new("stage_only", AppUpdatePolicy::Auto);
        fixture.publish("0.2.0", false, &msi_bytes(0x41));
        let launcher = RecordingLauncher::new();
        match fixture.cycle(ApplyMode::StageOnly, &launcher) {
            CycleOutcome::Staged { version, path } => {
                assert_eq!(version, "0.2.0");
                assert!(path.is_file());
            }
            other => panic!("expected a staged package, got {other:?}"),
        }
        assert!(launcher.calls().is_empty());
        assert!(!fixture.service.paths().handoff().exists());
        assert_eq!(
            fixture.service.state().expect("state").phase,
            AppUpdatePhase::Staged
        );
    }

    #[test]
    fn an_installer_that_cannot_start_leaves_the_old_version_and_says_so() {
        let fixture = Fixture::new("launcher_fails", AppUpdatePolicy::Auto);
        fixture.publish("0.2.0", false, &msi_bytes(0x41));
        let outcome = fixture.cycle(ApplyMode::PerPolicy, &RecordingLauncher::failing());
        assert!(
            matches!(outcome, CycleOutcome::Failed { .. }),
            "{outcome:?}"
        );
        assert_eq!(outcome.exit_code(), 1);
        // The marker records the failure instead of excusing anything.
        match UpgradeHandoff::read(&fixture.service.paths().handoff()) {
            HandoffRead::Present(marker) => {
                assert_eq!(marker.state, HandoffState::Failed);
                assert!(!marker.suppresses_restart(now_ms()));
            }
            other => panic!("expected a failed marker, got {other:?}"),
        }
        let state = fixture.service.state().expect("state");
        assert_eq!(state.phase, AppUpdatePhase::Failed);
        assert!(state.detail.unwrap_or_default().contains("installer"));
    }

    #[test]
    fn a_tampered_package_is_refused_before_the_installer_is_written() {
        let fixture = Fixture::new("tampered", AppUpdatePolicy::Auto);
        let msi = msi_bytes(0x41);
        fixture.publish("0.2.0", false, &msi);
        // Replace the published MSI with a same-length tampered one.
        let mut tampered = msi.clone();
        tampered[10] = 0x99;
        let server = fixture.dir.join("server");
        let transport = FsTransport::new(&server);
        transport
            .publish(
                &format!("{}/BlackWall-Setup-x64.msi", server.display()),
                None,
                &tampered,
            )
            .expect("publish");

        let launcher = RecordingLauncher::new();
        let outcome = fixture.cycle(ApplyMode::PerPolicy, &launcher);
        assert!(
            matches!(outcome, CycleOutcome::Failed { .. }),
            "{outcome:?}"
        );
        assert!(launcher.calls().is_empty());
        assert!(!fixture.service.paths().handoff().exists());
        assert!(!fixture.dir.join("Staging/app/0.2.0").exists());
    }

    #[test]
    fn a_release_signed_by_another_key_is_refused() {
        let fixture = Fixture::new("wrong_key", AppUpdatePolicy::Auto);
        publish(
            &fixture.dir.join("server"),
            "0.2.0",
            false,
            &msi_bytes(0x41),
            &[9u8; 32],
        );
        let launcher = RecordingLauncher::new();
        assert!(matches!(
            fixture.cycle(ApplyMode::PerPolicy, &launcher),
            CycleOutcome::Failed { .. }
        ));
        assert!(launcher.calls().is_empty());
    }

    #[test]
    fn the_same_version_is_up_to_date_and_prunes_old_packages() {
        let fixture = Fixture::new("uptodate", AppUpdatePolicy::Auto);
        fixture.publish("0.1.0", false, &msi_bytes(0x41));
        // A package left by an earlier run.
        let stale = fixture.dir.join("Staging/app/0.0.9");
        std::fs::create_dir_all(&stale).expect("stale");
        let launcher = RecordingLauncher::new();
        match fixture.cycle(ApplyMode::PerPolicy, &launcher) {
            CycleOutcome::UpToDate { latest } => assert_eq!(latest, "0.1.0"),
            other => panic!("expected up_to_date, got {other:?}"),
        }
        assert!(!stale.exists());
        assert_eq!(
            fixture.service.state().expect("state").phase,
            AppUpdatePhase::UpToDate
        );
    }

    #[test]
    fn a_second_check_with_the_cached_etag_is_not_modified() {
        let fixture = Fixture::new("etag", AppUpdatePolicy::Notify);
        fixture.publish("0.2.0", false, &msi_bytes(0x41));
        // A periodic check is conditional and remembers the ETag once the release is announced.
        assert!(matches!(
            fixture.cycle(ApplyMode::PerPolicy, &RecordingLauncher::new()),
            CycleOutcome::Announced { .. }
        ));
        assert_eq!(
            fixture.cycle(ApplyMode::PerPolicy, &RecordingLauncher::new()),
            CycleOutcome::NotModified
        );
        // ...while a check that must act on the answer asks unconditionally.
        assert!(matches!(
            fixture.cycle(ApplyMode::StageOnly, &RecordingLauncher::new()),
            CycleOutcome::Staged { .. }
        ));
    }

    #[test]
    fn a_not_modified_check_still_moves_the_last_check_time() {
        let fixture = Fixture::new("etag_checked_at", AppUpdatePolicy::Notify);
        fixture.publish("0.2.0", false, &msi_bytes(0x41));
        let service = &fixture.service;
        let launcher = RecordingLauncher::new();
        let first = now_ms();
        assert!(matches!(
            service.cycle(first, ApplyMode::PerPolicy, &launcher, &logger()),
            CycleOutcome::Announced { .. }
        ));
        let announced = service.state().expect("state");
        assert_eq!(announced.checked_at_ms, first);

        let later = first + 60_000;
        assert_eq!(
            service.cycle(later, ApplyMode::PerPolicy, &launcher, &logger()),
            CycleOutcome::NotModified
        );
        // Only the time moved; the announcement is the one written by the first check.
        assert_eq!(
            service.state().expect("state"),
            AppUpdateState {
                checked_at_ms: later,
                ..announced
            }
        );
    }

    #[test]
    fn a_release_announced_under_notify_is_installed_once_the_policy_is_auto() {
        // The VM run of 0.1.0 -> 0.1.1: announced under the default `notify`, then the policy
        // file was set to `auto` and the service restarted. The periodic check must decide
        // the known release again under the new policy instead of answering `not_modified`.
        let fixture = Fixture::new("notify_then_auto", AppUpdatePolicy::Notify);
        let msi = msi_bytes(0x41);
        fixture.publish("0.2.0", false, &msi);
        assert!(matches!(
            fixture.cycle(ApplyMode::PerPolicy, &RecordingLauncher::new()),
            CycleOutcome::Announced { .. }
        ));

        // The same data directory under the new policy, as after `--app-update-policy auto`.
        let service = service_with_trust(&fixture.dir, Some(AppUpdatePolicy::Auto));
        let launcher = RecordingLauncher::new();
        let outcome = service.cycle(now_ms(), ApplyMode::PerPolicy, &launcher, &logger());
        assert!(
            matches!(outcome, CycleOutcome::InstallerStarted { ref version, .. } if version == "0.2.0"),
            "{outcome:?}"
        );
        assert_eq!(launcher.calls().len(), 1);
        let state = service.state().expect("state");
        assert_eq!(state.policy(), AppUpdatePolicy::Auto);
        assert_eq!(state.phase, AppUpdatePhase::Applying);
        // The installer was started for this release: the next periodic check is quiet.
        assert_eq!(
            service.cycle(now_ms(), ApplyMode::PerPolicy, &launcher, &logger()),
            CycleOutcome::NotModified
        );
        assert_eq!(launcher.calls().len(), 1);
    }

    #[test]
    fn a_failed_check_after_a_policy_change_does_not_hide_the_known_release() {
        // notify -> auto, and the first check under `auto` cannot reach the release host. The
        // failure rewrites the state under `auto`; the check after it must still fetch the
        // manifest rather than trust the ETag that was saved for the `notify` announcement.
        let fixture = Fixture::new("notify_auto_offline", AppUpdatePolicy::Notify);
        let msi = msi_bytes(0x41);
        fixture.publish("0.2.0", false, &msi);
        assert!(matches!(
            fixture.cycle(ApplyMode::PerPolicy, &RecordingLauncher::new()),
            CycleOutcome::Announced { .. }
        ));

        let server = fixture.dir.join("server");
        let offline = fixture.dir.join("server-offline");
        std::fs::rename(&server, &offline).expect("take the release host away");
        let service = service_with_trust(&fixture.dir, Some(AppUpdatePolicy::Auto));
        let launcher = RecordingLauncher::new();
        let outcome = service.cycle(now_ms(), ApplyMode::PerPolicy, &launcher, &logger());
        assert!(
            matches!(outcome, CycleOutcome::Failed { .. }),
            "{outcome:?}"
        );
        assert!(launcher.calls().is_empty());

        std::fs::rename(&offline, &server).expect("bring the release host back");
        let outcome = service.cycle(now_ms(), ApplyMode::PerPolicy, &launcher, &logger());
        assert!(
            matches!(outcome, CycleOutcome::InstallerStarted { .. }),
            "{outcome:?}"
        );
        assert_eq!(launcher.calls().len(), 1);
    }

    #[test]
    fn a_failed_check_does_not_hide_an_announced_release_for_good() {
        // notify: announced, ETag remembered. One check that cannot reach the release host
        // replaces the announcement with "check failed"; the check after it must announce
        // the release again instead of being answered `304` with the failure left on screen.
        let fixture = Fixture::new("announced_then_offline", AppUpdatePolicy::Notify);
        fixture.publish("0.2.0", false, &msi_bytes(0x41));
        assert!(matches!(
            fixture.cycle(ApplyMode::PerPolicy, &RecordingLauncher::new()),
            CycleOutcome::Announced { .. }
        ));

        let server = fixture.dir.join("server");
        let offline = fixture.dir.join("server-offline");
        std::fs::rename(&server, &offline).expect("take the release host away");
        let outcome = fixture.cycle(ApplyMode::PerPolicy, &RecordingLauncher::new());
        assert!(
            matches!(outcome, CycleOutcome::Failed { .. }),
            "{outcome:?}"
        );

        std::fs::rename(&offline, &server).expect("bring the release host back");
        let outcome = fixture.cycle(ApplyMode::PerPolicy, &RecordingLauncher::new());
        assert!(
            matches!(outcome, CycleOutcome::Announced { .. }),
            "{outcome:?}"
        );
        let state = fixture.service.state().expect("state");
        assert_eq!(state.phase, AppUpdatePhase::Available);
    }

    #[test]
    fn a_download_that_failed_under_auto_is_tried_again_by_the_next_periodic_check() {
        let fixture = Fixture::new("auto_stage_retry", AppUpdatePolicy::Auto);
        let msi = msi_bytes(0x41);
        fixture.publish("0.2.0", false, &msi);
        // The package is not on the release host yet (or the download broke off).
        let transport = FsTransport::new(fixture.dir.join("server"));
        let base = fixture.dir.join("server").display().to_string();
        let msi_url = format!("{base}/BlackWall-Setup-x64.msi");
        transport
            .publish(&msi_url, None, b"cut short")
            .expect("publish a broken package");
        let launcher = RecordingLauncher::new();
        let outcome = fixture.cycle(ApplyMode::PerPolicy, &launcher);
        assert!(
            matches!(outcome, CycleOutcome::Failed { .. }),
            "{outcome:?}"
        );
        assert!(launcher.calls().is_empty());
        assert_eq!(
            fixture.service.state().expect("state").phase,
            AppUpdatePhase::Failed
        );

        // The package is whole now; nothing else about the release changed (same ETag).
        transport
            .publish(&msi_url, None, &msi)
            .expect("publish the package");
        let outcome = fixture.cycle(ApplyMode::PerPolicy, &launcher);
        assert!(
            matches!(outcome, CycleOutcome::InstallerStarted { .. }),
            "{outcome:?}"
        );
        assert_eq!(launcher.calls().len(), 1);
    }

    #[test]
    fn a_release_staged_by_the_one_shot_check_is_still_decided_by_the_periodic_check() {
        // `--app-update-check` stages and never installs. It must not leave the periodic
        // check believing the release was already dealt with.
        let fixture = Fixture::new("stage_only_then_auto", AppUpdatePolicy::Auto);
        fixture.publish("0.2.0", false, &msi_bytes(0x41));
        let launcher = RecordingLauncher::new();
        assert!(matches!(
            fixture.cycle(ApplyMode::StageOnly, &launcher),
            CycleOutcome::Staged { .. }
        ));
        assert!(launcher.calls().is_empty());
        let outcome = fixture.cycle(ApplyMode::PerPolicy, &launcher);
        assert!(
            matches!(outcome, CycleOutcome::InstallerStarted { .. }),
            "{outcome:?}"
        );
        assert_eq!(launcher.calls().len(), 1);
    }

    #[test]
    fn a_driver_release_announced_under_auto_stays_announced() {
        // `auto` never installs a release that changes the driver; it is announced once and
        // the periodic check is quiet after that, exactly as under `notify`.
        let fixture = Fixture::new("auto_driver_quiet", AppUpdatePolicy::Auto);
        fixture.publish("0.2.0", true, &msi_bytes(0x41));
        let launcher = RecordingLauncher::new();
        assert!(matches!(
            fixture.cycle(ApplyMode::PerPolicy, &launcher),
            CycleOutcome::Announced { .. }
        ));
        assert_eq!(
            fixture.cycle(ApplyMode::PerPolicy, &launcher),
            CycleOutcome::NotModified
        );
        assert!(launcher.calls().is_empty());
    }

    #[test]
    fn the_placeholder_key_stops_the_cycle_before_any_traffic() {
        let dir = scratch("no_key");
        // No trust key at all: the shipped state until the owner runs the helper. It is
        // forced here because the compiled-in key file holds a real key after that.
        let service = AppUpdateService::new(
            AppUpdatePaths::new(&dir),
            dir.join("server").display().to_string(),
            Some(AppUpdatePolicy::Notify),
            Duration::from_secs(60),
        )
        .with_placeholder_key();
        let outcome = service.cycle(
            now_ms(),
            ApplyMode::PerPolicy,
            &RecordingLauncher::new(),
            &logger(),
        );
        assert_eq!(outcome, CycleOutcome::NoTrustKey);
        let state = service.state().expect("state");
        assert_eq!(state.phase, AppUpdatePhase::Failed);
        assert!(state
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("신뢰 키")));
        assert!(dir.join("logs/app-update.log").is_file());
    }

    #[test]
    fn a_policy_of_off_does_not_even_look() {
        let fixture = Fixture::new("off", AppUpdatePolicy::Off);
        fixture.publish("0.2.0", false, &msi_bytes(0x41));
        let launcher = RecordingLauncher::new();
        assert_eq!(
            fixture.cycle(ApplyMode::PerPolicy, &launcher),
            CycleOutcome::Disabled
        );
        // Even the user's answer does not override a policy they set to off.
        assert_eq!(
            fixture.cycle(ApplyMode::UserConfirmed, &launcher),
            CycleOutcome::Disabled
        );
        assert!(launcher.calls().is_empty());
        assert!(!fixture.dir.join("Staging/app/app-manifest.etag").exists());
    }

    #[test]
    fn the_policy_file_wins_over_the_default_and_an_override_wins_over_the_file() {
        let dir = scratch("policy_precedence");
        let service = AppUpdateService::new(
            AppUpdatePaths::new(&dir),
            BASE,
            None,
            Duration::from_secs(60),
        );
        assert_eq!(service.policy(), AppUpdatePolicy::Notify);
        service.set_policy(AppUpdatePolicy::Auto).expect("save");
        assert_eq!(service.policy(), AppUpdatePolicy::Auto);
        assert_eq!(
            AppUpdateService::new(
                AppUpdatePaths::new(&dir),
                BASE,
                Some(AppUpdatePolicy::Off),
                Duration::from_secs(60)
            )
            .policy(),
            AppUpdatePolicy::Off
        );
    }

    #[test]
    fn transport_selection_follows_the_base() {
        // A folder is a release server (the VM case): it answers 404 for anything else.
        let dir = scratch("transport");
        let fs = transport_for(&dir.display().to_string());
        assert!(matches!(
            fs.get(&blackwall_intel::HttpRequest::get("https://x/y")),
            Ok(response) if response.status == 404
        ));
        // A URL uses the TLS transport. On a host without it the transport reports itself
        // unavailable rather than pretending; on Windows this test must NOT issue the request,
        // because a unit test that reaches github makes the suite depend on the network.
        #[cfg(not(windows))]
        {
            let tls = transport_for(BASE);
            assert!(tls.get(&blackwall_intel::HttpRequest::get(BASE)).is_err());
        }
        #[cfg(windows)]
        {
            assert!(blackwall_intel::transport::TlsHttpTransport::is_supported());
        }
    }

    #[test]
    fn an_installer_is_asked_for_the_staged_package_only() {
        let launcher = RecordingLauncher::new();
        let dir = scratch("launcher");
        let package = dir.join("BlackWall.msi");
        std::fs::write(&package, b"package").expect("write");
        let pid = launcher
            .launch(&package, &dir.join("logs/msi.log"))
            .expect("launch");
        assert_eq!(pid, 4_242);
        assert_eq!(launcher.calls().len(), 1);
        assert_eq!(launcher.calls()[0].0, package);
        assert!(RecordingLauncher::failing()
            .launch(&package, &dir.join("x.log"))
            .is_err());
    }

    #[test]
    fn the_msiexec_command_line_is_quiet_and_never_reboots() {
        let line = MsiexecLauncher::command_line(
            Path::new(r"C:\ProgramData\BlackWall\Staging\app\0.2.0\BlackWall.msi"),
            Path::new(r"C:\ProgramData\BlackWall\logs\app-update-msi.log"),
        );
        assert!(line.contains("msiexec.exe /i \"C:\\ProgramData"), "{line}");
        assert!(line.contains("/qn"), "{line}");
        assert!(line.contains("/norestart"), "{line}");
        assert!(line.contains("/l*v"), "{line}");
    }

    #[test]
    fn an_in_flight_handoff_from_the_previous_version_is_reconciled() {
        let dir = scratch("reconcile_old");
        let service = service_with_trust(&dir, Some(AppUpdatePolicy::Notify));
        let now = 1_800_000_000_000u64;
        let msi = dir.join("BlackWall.msi");
        let handoff = UpgradeHandoff::preparing("0.1.0", "0.2.0", &msi, &sha256(b"x"), now)
            .with_launcher_pid(9);
        handoff.write(&service.paths().handoff()).expect("write");

        assert_eq!(
            service.reconcile_startup(now + 1_000, &logger()),
            StartupReconcile::Incomplete {
                wanted: "0.2.0".to_string(),
                running: "0.1.0".to_string(),
            }
        );
        // The old version is intact, the failure is on disk, the marker is terminal.
        match UpgradeHandoff::read(&service.paths().handoff()) {
            HandoffRead::Present(marker) => assert_eq!(marker.state, HandoffState::Failed),
            other => panic!("expected a failed marker, got {other:?}"),
        }
        let state = service.state().expect("state");
        assert_eq!(state.phase, AppUpdatePhase::Failed);
        assert!(dir.join("logs/app-update.log").is_file());
    }

    #[test]
    fn a_failure_recorded_by_the_supervisor_replaces_the_applying_state() {
        // The installer never finished: the supervisor wrote the failed marker and started
        // the old service again, while the state the tray reads still said "applying".
        let dir = scratch("reconcile_supervisor_failed");
        let service = service_with_trust(&dir, Some(AppUpdatePolicy::Auto));
        let now = 1_800_000_000_000u64;
        let msi = dir.join("BlackWall.msi");
        UpgradeHandoff::preparing("0.1.0", "0.2.0", &msi, &sha256(b"x"), now)
            .finished(HandoffState::Failed, "installer did not finish", now)
            .write(&service.paths().handoff())
            .expect("write");
        let applying = AppUpdateState {
            phase: AppUpdatePhase::Applying,
            ..AppUpdateState::idle(AppUpdatePolicy::Auto, "0.1.0", now)
        };
        service.write_state(&applying, &logger());

        assert_eq!(
            service.reconcile_startup(now + 1_000, &logger()),
            StartupReconcile::Failed {
                detail: "installer did not finish".to_string(),
            }
        );
        let state = service.state().expect("state");
        assert_eq!(state.phase, AppUpdatePhase::Failed);
    }

    #[test]
    fn a_landed_upgrade_is_recorded_and_the_marker_cleared() {
        let dir = scratch("reconcile_new");
        let service =
            service_with_trust(&dir, Some(AppUpdatePolicy::Auto)).with_current_version("0.2.0");
        let now = 1_800_000_000_000u64;
        let handoff = UpgradeHandoff::preparing(
            "0.1.0",
            "0.2.0",
            &dir.join("BlackWall.msi"),
            &sha256(b"x"),
            now,
        )
        .with_launcher_pid(9);
        handoff.write(&service.paths().handoff()).expect("write");

        assert_eq!(
            service.reconcile_startup(now + 1_000, &logger()),
            StartupReconcile::Installed {
                version: "0.2.0".to_string()
            }
        );
        assert!(!service.paths().handoff().exists());
        let state = service.state().expect("state");
        assert_eq!(state.phase, AppUpdatePhase::UpToDate);
        assert_eq!(state.current_version, "0.2.0");
        assert!(
            !dir.join("Staging/app/0.2.0").exists(),
            "the package it installed is pruned"
        );
    }

    #[test]
    fn a_malformed_marker_is_removed_and_reported() {
        let dir = scratch("reconcile_bad");
        let service = service_with_trust(&dir, None);
        std::fs::write(service.paths().handoff(), b"{").expect("write");
        match service.reconcile_startup(1_000, &logger()) {
            StartupReconcile::Unusable { .. } => {}
            other => panic!("expected unusable, got {other:?}"),
        }
        assert!(!service.paths().handoff().exists());
    }

    #[test]
    fn nothing_to_reconcile_without_a_marker() {
        let dir = scratch("reconcile_none");
        let service = service_with_trust(&dir, None);
        assert_eq!(
            service.reconcile_startup(1_000, &logger()),
            StartupReconcile::None
        );
    }

    #[test]
    fn the_supervisor_restarts_a_service_whose_installer_never_finished() {
        let dir = scratch("supervisor_timeout");
        let paths = AppUpdatePaths::new(&dir);
        let now = now_ms();
        // A marker that is already past its window.
        let mut handoff = UpgradeHandoff::preparing(
            "0.1.0",
            "0.2.0",
            &dir.join("BlackWall.msi"),
            &sha256(b"x"),
            now.saturating_sub(2),
        )
        .with_launcher_pid(4_242);
        handoff.expires_at_ms = now.saturating_sub(1);
        handoff.write(&paths.handoff()).expect("write");
        let logger = logger();
        let supervisor = InstallSupervisor::new(paths.clone(), &logger);
        let called = std::sync::atomic::AtomicUsize::new(0);
        let outcome = supervisor.run(|| {
            called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        });
        assert!(
            matches!(outcome, SupervisorOutcome::Restarted { .. }),
            "{outcome:?}"
        );
        assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 1);
        match UpgradeHandoff::read(&paths.handoff()) {
            HandoffRead::Present(marker) => assert_eq!(marker.state, HandoffState::Failed),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_supervisor_does_not_restart_a_finished_install() {
        let dir = scratch("supervisor_done");
        let paths = AppUpdatePaths::new(&dir);
        let now = now_ms();
        let handoff =
            UpgradeHandoff::preparing("0.1.0", "0.2.0", &dir.join("x.msi"), &sha256(b"x"), now)
                .with_launcher_pid(1)
                .finished(HandoffState::Installed, "ok", now);
        handoff.write(&paths.handoff()).expect("write");
        let logger = logger();
        let supervisor = InstallSupervisor::new(paths, &logger);
        let outcome = supervisor.run(|| panic!("must not start the service"));
        assert!(
            matches!(outcome, SupervisorOutcome::Installed { .. }),
            "{outcome:?}"
        );
    }

    #[test]
    fn the_supervisor_does_nothing_without_a_marker() {
        let dir = scratch("supervisor_none");
        let logger = logger();
        let supervisor = InstallSupervisor::new(AppUpdatePaths::new(&dir), &logger);
        assert_eq!(supervisor.run(|| Ok(())), SupervisorOutcome::NothingToWatch);
    }

    #[test]
    fn key_generation_signing_and_verification_round_trip() {
        let dir = scratch("keys");
        let material = generate_key_pair(&dir).expect("keygen");
        assert!(material.seed_file.is_file());
        assert!(material.public_key_file.is_file());
        assert_eq!(material.public_key_hex.len(), 64);
        assert!(std::fs::read_to_string(&material.public_key_file)
            .expect("read")
            .contains(&material.public_key_hex));

        let manifest = dir.join("blackwall-app-manifest.json");
        std::fs::write(&manifest, manifest_json("0.2.0", false, &msi_bytes(1))).expect("write");
        let signature = sign_manifest_file(&manifest, &material.seed_file, None).expect("sign");
        assert!(signature
            .to_string_lossy()
            .ends_with("blackwall-app-manifest.json.sig"));
        verify_signature(&manifest, &signature, &material.public_key_hex).expect("verify");

        // A single edited byte in the manifest breaks it.
        let mut body = std::fs::read(&manifest).expect("read");
        body.push(b' ');
        std::fs::write(&manifest, &body).expect("write");
        assert!(verify_signature(&manifest, &signature, &material.public_key_hex).is_err());
    }

    #[test]
    fn signing_refuses_a_seed_that_is_not_a_seed() {
        let dir = scratch("bad_seed");
        let seed = dir.join("seed");
        std::fs::write(&seed, b"nothex").expect("write");
        let manifest = dir.join("m.json");
        std::fs::write(&manifest, b"{}").expect("write");
        assert!(sign_manifest_file(&manifest, &seed, None).is_err());
    }

    #[test]
    fn exit_codes_are_non_zero_only_for_failures() {
        assert_eq!(CycleOutcome::NotModified.exit_code(), 0);
        assert_eq!(CycleOutcome::Disabled.exit_code(), 0);
        assert_eq!(CycleOutcome::NoTrustKey.exit_code(), 1);
        assert_eq!(
            CycleOutcome::Failed {
                detail: "x".to_string()
            }
            .exit_code(),
            1
        );
        assert!(CycleOutcome::InstallerStarted {
            version: "0.2.0".to_string(),
            pid: 1
        }
        .wants_stop());
        assert!(!CycleOutcome::Staged {
            version: "0.2.0".to_string(),
            path: PathBuf::from("x")
        }
        .wants_stop());
        assert_eq!(
            CycleOutcome::Announced {
                version: "0.2.0".to_string(),
                reason: "policy_notify",
                driver_changed: false,
            }
            .summary(),
            "announced version=0.2.0 reason=policy_notify driver_changed=false"
        );
    }

    #[test]
    fn the_release_upper_bound_is_the_one_the_intel_layer_enforces() {
        // One constant: what validation accepts is what the transport can download.
        assert_eq!(
            blackwall_intel::app_update::MAX_APP_MSI_BYTES,
            blackwall_intel::transport::MAX_TLS_BODY_BYTES as u64
        );
        assert_eq!(blackwall_intel::app_update::APP_STAGING_SUBDIR, "app");
    }
}
