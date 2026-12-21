//! `blackwall-svc --doctor` — preflight, self-diagnostics and the self-healing fallbacks.
//!
//! Sixteen checks, each answering one question the service needs a "yes" to before it can
//! claim to protect anything:
//!
//! | id | question |
//! | :--- | :--- |
//! | `kernel-port` | is `\BlackWallFltPort` reachable (is the signed driver loaded)? |
//! | `etw` | is the `Kernel-Process` ETW session running — directly when this process is elevated, else from the service's SCM state and its own log (`etw_started` / `etw_stats` / `etw_unavailable`)? |
//! | `intel-db` | is `blackwall_intel.db` structurally sound? |
//! | `config-json` | are `allowlist.json` and `registry.json` parseable? |
//! | `font` | is a Korean font available for the dashboard? |
//! | `data-dir` | is `%ProgramData%\BlackWall` sound, and are the decoys intact? (a standard-user write probe is skipped: the folder is SYSTEM/Administrators-only by design, wave 12) |
//! | `driver-staging` | is a signed `blackwall_flt.sys` staged in Program Files? |
//! | `isolation-state` | did a previous run leave the host isolated? |
//! | `retention` | are the logs and the quarantine within their long-run budget? |
//! | `startup-lock` | does another BlackWall service hold this data folder? |
//! | `intel-rules` | is the installed YARA rule bundle the one actually compiled, and can it self-heal? |
//! | `service-recovery` | does the SCM still hold the five-step restart ladder, and can the doctor re-apply it? |
//! | `ipc-pipe` | who holds `\\.\pipe\BlackWallIPC` and `\\.\pipe\BlackWallIPCControl` right now — this product, nobody, or somebody else? — and what the service's own minute-by-minute audit recorded (wave 20) |
//! | `allowlist-integrity` | was `allowlist.json` edited by something that is not this service? |
//!
//! Two design rules make this honest:
//!
//! * **A missing optional component is `WARN`, not `FAIL`.** The kernel filter, the driver
//!   and the font are all optional at runtime; only real corruption or an unusable data
//!   directory is a `FAIL`. The service keeps working with warnings (that is what
//!   "graceful fallback" means), so a warning must not stop anything.
//! * **Repairs are narrow and reversible.** Only a *corrupt* `intel.db` / `allowlist.json` /
//!   `registry.json` is touched, and always by renaming it to `<name>.corrupt-<stamp>`
//!   first. Nothing is ever deleted, and `--no-repair` turns even that off.
//!
//! Every check takes a [`DoctorEnv`], so the whole report is exercised on Linux with
//! synthetic files instead of being `cfg(windows)`-only code that CI never runs.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use blackwall_core::canary::default_set;

use crate::authz;
use crate::cli::CliOptions;
use crate::config;
use crate::flt_port::{probe_kernel_port, PortProbe};
use crate::whitelist;

/// Version of the `--json` document; the dashboard reads it, so it only changes with the
/// dashboard.
pub const DOCTOR_SCHEMA_VERSION: u32 = 1;
/// Exit code when at least one check failed.
pub const EXIT_DOCTOR_FAIL: u8 = 1;

/// Outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckStatus {
    /// Configured and healthy.
    Pass,
    /// Works with a degraded or absent optional component; nothing to fix for protection.
    Warn,
    /// Protection cannot do its job until this is fixed.
    Fail,
}

impl CheckStatus {
    /// Upper-case name used by the human report and the JSON document.
    pub const fn name(self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        }
    }
}

/// One check result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckResult {
    /// Stable identifier (`kernel-port`, `intel-db`, ...).
    pub id: &'static str,
    /// Human-readable title.
    pub title: &'static str,
    /// Outcome.
    pub status: CheckStatus,
    /// What was measured, in one sentence.
    pub detail: String,
    /// What the user or the installer should do, when something is wrong.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// What this run changed on disk (repairs only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// `true` when `action` is a repair that already happened, not an advisory.
    ///
    /// The distinction is the whole reason the field exists: `--doctor --json` used to say
    /// "something was fixed" only inside a sentence, so a caller (and the dashboard) had to
    /// grep prose to count repairs. A fix is a fact about the run, not a style of wording
    /// (KH-073).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fixed: bool,
}

impl CheckResult {
    fn pass(id: &'static str, title: &'static str, detail: impl Into<String>) -> Self {
        Self {
            id,
            title,
            status: CheckStatus::Pass,
            detail: detail.into(),
            remediation: None,
            action: None,
            fixed: false,
        }
    }

    fn warn(id: &'static str, title: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Warn,
            remediation: None,
            action: None,
            fixed: false,
            ..Self::pass(id, title, detail)
        }
    }

    fn fail(id: &'static str, title: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Fail,
            remediation: None,
            action: None,
            fixed: false,
            ..Self::pass(id, title, detail)
        }
    }

    fn with_remediation(mut self, hint: impl Into<String>) -> Self {
        self.remediation = Some(hint.into());
        self
    }

    /// An advisory: something the service will do by itself later (`--prune-only`).
    ///
    /// It carries an `action` for the human report but is **not** counted as a repair —
    /// the run did not change anything here.
    fn with_action(mut self, action: impl Into<String>) -> Self {
        self.action = Some(action.into());
        self.fixed = false;
        self
    }

    /// A repair this run performed: `fixed` is what the summary counts.
    fn with_fix(mut self, action: impl Into<String>) -> Self {
        self.action = Some(action.into());
        self.fixed = true;
        self
    }
}

/// Everything the checks look at.
///
/// Built from the CLI (and therefore from the same defaults the service uses) in
/// [`DoctorEnv::from_cli`], or by hand in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorEnv {
    /// `windows` or the host OS name.
    pub platform: String,
    /// Whether this process holds an elevated token.
    pub elevated: bool,
    /// What the SCM said about the installed `BlackWall` service when this run began.
    ///
    /// A standard-user doctor cannot open the `Kernel-Process` ETW session or write into
    /// `%ProgramData%\BlackWall` itself — the LocalSystem service owns both. This says whether
    /// that service is actually running, so the checks can report its state instead of this
    /// process's token (`ServiceState::NotEvaluated` off Windows and in synthetic environments).
    pub service_state: ServiceState,
    /// Data root (`%ProgramData%\BlackWall`).
    pub data_dir: PathBuf,
    /// `blackwall_intel.db`.
    pub intel_db: PathBuf,
    /// `allowlist.json`.
    pub allowlist_file: PathBuf,
    /// `watchdogs\registry.json`.
    pub decoy_registry: PathBuf,
    /// Directory holding `malgun.ttf` (`%WINDIR%\Fonts`).
    pub fonts_dir: PathBuf,
    /// `%ProgramFiles%\BlackWall\driver`.
    pub driver_dir: PathBuf,
    /// Directories the service protects (and where the decoys live).
    pub watch_dirs: Vec<PathBuf>,
    /// The installed YARA rule bundle (`<intel>\rules`).
    ///
    /// Kept as its own field so a test can point it at a fixture without inventing a whole
    /// intel directory: the `intel-rules` check reads exactly this path and nothing else.
    pub rules_root: PathBuf,
    /// Quarantine root (`%ProgramData%\BlackWall\Quarantine`).
    pub quarantine_root: PathBuf,
    /// `crash_state.json` under the data directory (hardening wave 11).
    pub crash_state: PathBuf,
    /// The service log, when one is configured.
    pub log_file: Option<PathBuf>,
    /// Repair corrupt files (rename them aside and re-initialise).
    pub repair: bool,
    /// Phase 4 test hook port (`--test-exfil-loopback-port`); `Some` is reported as WARN.
    pub test_exfil_loopback_port: Option<u16>,
}

impl DoctorEnv {
    /// Resolves the real paths from the same configuration the service uses.
    pub fn from_cli(options: &CliOptions) -> Self {
        let intel_dir = options
            .intel_dir
            .clone()
            .unwrap_or_else(config::default_intel_dir);
        let data_dir = intel_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| intel_dir.clone());
        let quilt = options
            .quarantine_dir
            .clone()
            .unwrap_or_else(config::default_quarantine_root);
        let watch_dirs = if options.watch_dirs.is_empty() {
            config::default_watch_dirs()
        } else {
            options.watch_dirs.clone()
        };

        Self {
            platform: std::env::consts::OS.to_string(),
            elevated: authz::process_is_elevated(),
            service_state: query_service_state(),
            data_dir: data_dir.clone(),
            intel_db: intel_dir.join(blackwall_intel::DB_FILE_NAME),
            rules_root: intel_dir.join(blackwall_intel::RULES_SUBDIR),
            allowlist_file: options
                .allowlist_file
                .clone()
                .unwrap_or_else(config::default_allowlist_path),
            decoy_registry: config::default_watchdog_dir(&quilt)
                .join(crate::watchdog::REGISTRY_FILE),
            fonts_dir: fonts_dir(),
            driver_dir: program_files_blackwall(),
            watch_dirs,
            quarantine_root: quilt,
            crash_state: blackwall_core::crash::path_in(&data_dir),
            log_file: crate::config::effective_log_file(options),
            repair: !options.no_repair,
            test_exfil_loopback_port: options.test_exfil_loopback_port,
        }
    }

    /// `true` when the checks run on Windows (kernel/ETW/ACL checks are meaningful).
    pub fn is_windows(&self) -> bool {
        self.platform.eq_ignore_ascii_case("windows")
    }
}

/// What the SCM says about the installed `BlackWall` service when the doctor starts.
///
/// The doctor is often a standard-user process (the tray runs it without elevation), and such
/// a process can neither open the `Kernel-Process` ETW session nor write into
/// `%ProgramData%\BlackWall` — and it does not need to: the LocalSystem service owns both.
/// This is the "is that service running" half of the question; the service's own log is the
/// other half ([`etw_log_state`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceState {
    /// The service exists and its state is `SERVICE_RUNNING`.
    Running,
    /// Installed but not running (`stopped`, `start pending`, …).
    NotRunning { label: String },
    /// No service of this name is registered on the host.
    NotInstalled,
    /// This platform has no SCM to ask (Linux hosts and synthetic test environments).
    NotEvaluated,
    /// The SCM could not be asked, and why.
    Unknown { detail: String },
}

/// Turns the SCM's `dwCurrentState` into a [`ServiceState`].
///
/// The numbers are the `SERVICE_*` constants (`SERVICE_STOPPED = 1` … `SERVICE_RUNNING = 4`,
/// `SERVICE_CONTINUE_PENDING = 8`). Kept as plain numbers so the table is tested on Linux.
pub fn service_state_from_scm(current_state: u32) -> ServiceState {
    match current_state {
        4 => ServiceState::Running,
        1 => ServiceState::NotRunning {
            label: "stopped".to_string(),
        },
        2 => ServiceState::NotRunning {
            label: "start pending".to_string(),
        },
        3 => ServiceState::NotRunning {
            label: "stop pending".to_string(),
        },
        5 => ServiceState::NotRunning {
            label: "continue pending".to_string(),
        },
        6 => ServiceState::NotRunning {
            label: "pause pending".to_string(),
        },
        7 => ServiceState::NotRunning {
            label: "paused".to_string(),
        },
        other => ServiceState::Unknown {
            detail: format!("the SCM reported state {other}"),
        },
    }
}

/// Reads the SCM state of `BlackWall`.
///
/// Interactive users hold `SERVICE_QUERY_STATUS` on a service created with the default service
/// descriptor, so a standard-user doctor gets a real answer here without elevation.
#[cfg(windows)]
pub fn query_service_state() -> ServiceState {
    service_query::query()
}

/// No SCM outside Windows.
#[cfg(not(windows))]
pub fn query_service_state() -> ServiceState {
    ServiceState::NotEvaluated
}

#[cfg(windows)]
mod service_query {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
    };

    use super::{service_state_from_scm, ServiceState};
    use crate::scm_hardening::SERVICE_NAME;

    pub fn query() -> ServiceState {
        let wide: Vec<u16> = SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: every handle opened here is closed before returning, and the status struct
        // is a local the SCM writes into with the size we pass.
        unsafe {
            let manager = match OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) {
                Ok(handle) => handle,
                Err(err) => {
                    return ServiceState::Unknown {
                        detail: format!("cannot open the SCM: {err}"),
                    }
                }
            };
            let service = match OpenServiceW(manager, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS) {
                Ok(handle) => handle,
                Err(err) => {
                    let _ = CloseServiceHandle(manager);
                    if err.code().0 as u32 & 0xFFFF == ERROR_SERVICE_DOES_NOT_EXIST.0 & 0xFFFF {
                        return ServiceState::NotInstalled;
                    }
                    return ServiceState::Unknown {
                        detail: format!("cannot open the {SERVICE_NAME} service: {err}"),
                    };
                }
            };
            let mut status = SERVICE_STATUS_PROCESS::default();
            let buffer = std::slice::from_raw_parts_mut(
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            );
            let mut needed = 0u32;
            let result =
                QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, Some(buffer), &mut needed);
            let _ = CloseServiceHandle(service);
            let _ = CloseServiceHandle(manager);
            if result.is_err() {
                return ServiceState::Unknown {
                    detail: format!("QueryServiceStatusEx({SERVICE_NAME}) failed: {result:?}"),
                };
            }
            service_state_from_scm(status.dwCurrentState.0)
        }
    }
}

/// One sentence about the service's SCM state, shared by the checks that report it.
fn service_state_sentence(state: &ServiceState) -> String {
    match state {
        ServiceState::Running => "the SCM reports the BlackWall service is running".to_string(),
        ServiceState::NotRunning { label } => {
            format!("the SCM reports the BlackWall service is {label}")
        }
        ServiceState::NotInstalled => "no BlackWall service is installed on this host".to_string(),
        ServiceState::NotEvaluated => {
            "the SCM service state was not evaluated on this platform".to_string()
        }
        ServiceState::Unknown { detail } => {
            format!("the SCM service state could not be read ({detail})")
        }
    }
}

fn fonts_dir() -> PathBuf {
    if let Some(windir) = std::env::var_os("WINDIR") {
        return PathBuf::from(windir).join("Fonts");
    }
    PathBuf::from(r"C:\Windows\Fonts")
}

fn program_files_blackwall() -> PathBuf {
    if let Some(program_files) = std::env::var_os("ProgramFiles") {
        return PathBuf::from(program_files)
            .join("BlackWall")
            .join("driver");
    }
    PathBuf::from(r"C:\Program Files\BlackWall\driver")
}

/// The whole report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    /// Schema version of this document.
    pub schema_version: u32,
    /// When the report was produced (Unix epoch milliseconds).
    pub generated_at_ms: u64,
    /// Host platform.
    pub platform: String,
    /// Whether the checks ran with an elevated token.
    pub elevated: bool,
    /// Worst status of all checks.
    pub overall: CheckStatus,
    /// Number of `PASS` checks.
    pub passed: usize,
    /// Number of `WARN` checks.
    pub warned: usize,
    /// Number of `FAIL` checks.
    pub failed: usize,
    /// Number of checks this run repaired (`action` + `fixed`).
    ///
    /// An additional schema-1 field: `passed`/`warned`/`failed` keep their meaning, so an
    /// older reader is unaffected, and a newer reader no longer has to infer repairs from
    /// the wording of `action` (KH-073).
    #[serde(default)]
    pub fixed: usize,
    /// One entry per check, in reporting order.
    pub checks: Vec<CheckResult>,
}

impl DoctorReport {
    /// `true` when the report should make a script exit non-zero.
    pub fn has_failures(&self) -> bool {
        self.failed > 0
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn stamp() -> String {
    format!("{}", now_ms())
}

/// Runs all seventeen checks.
pub fn check_all(env: &DoctorEnv) -> DoctorReport {
    check_all_with(env, &PlatformRecovery)
}

/// [`check_all`] with an injectable view of the SCM.
///
/// The `service-recovery` check has six outcomes and five of them only exist on Windows, so the
/// backend is a parameter: the whole decision table is exercised on Linux with a fake that
/// answers "installed", "drifted", "refused to re-apply" without an SCM (KH-048).
pub fn check_all_with(env: &DoctorEnv, recovery: &dyn RecoveryBackend) -> DoctorReport {
    let checks = vec![
        check_kernel_port(env),
        check_etw(env),
        check_intel_db(env),
        check_config_json(env),
        check_font(env),
        check_data_dir(env),
        check_driver_staging(env),
        check_isolation_state(env),
        check_retention(env),
        check_startup_lock(env),
        check_intel_rules(env),
        check_service_recovery(env, recovery),
        check_firewall_engine(env),
        check_crash_loop(env),
        check_ipc_pipe(env),
        check_allowlist_integrity(env),
        check_read_canary(env),
    ];
    let passed = checks
        .iter()
        .filter(|check| check.status == CheckStatus::Pass)
        .count();
    let warned = checks
        .iter()
        .filter(|check| check.status == CheckStatus::Warn)
        .count();
    let failed = checks
        .iter()
        .filter(|check| check.status == CheckStatus::Fail)
        .count();
    let fixed = checks.iter().filter(|check| check.fixed).count();
    let overall = if failed > 0 {
        CheckStatus::Fail
    } else if warned > 0 {
        CheckStatus::Warn
    } else {
        CheckStatus::Pass
    };

    DoctorReport {
        schema_version: DOCTOR_SCHEMA_VERSION,
        generated_at_ms: now_ms(),
        platform: env.platform.clone(),
        elevated: env.elevated,
        overall,
        passed,
        warned,
        failed,
        fixed,
        checks,
    }
}

/// 14. Crash history: is protection being restarted after dying, over and over?
///
/// The question the notification area cannot answer (hardening wave 11). A service that
/// crashes on start, is restarted by the SCM, crashes again and never gets far enough to
/// protect anything looks exactly like a healthy one from the tray if the tray cannot reach
/// it — and the log that would say so is empty, because a service that dies before it opens
/// the log writes nothing at all.
///
/// `FAIL` only for an unresolved loop (the rule of KH-090: FAIL means protection is not
/// working *now*). A single death in the last day is a `WARN` — a power cut is not a defect —
/// and a host where the service never ran under this data folder is a `PASS`.
fn check_crash_loop(env: &DoctorEnv) -> CheckResult {
    use blackwall_core::crash::{
        CrashLedger, CRASH_LOOP_THRESHOLD, CRASH_LOOP_WINDOW_MS, HISTORY_WINDOW_MS,
    };

    const ID: &str = "crash-loop";
    const TITLE: &str = "crash history";
    let present = env.crash_state.is_file();
    let (ledger, notes) = CrashLedger::load(&env.crash_state);
    let state = ledger.state();

    if !notes.is_empty() {
        return CheckResult::warn(
            ID,
            TITLE,
            format!(
                "{}; {} — the history is incomplete from here on",
                notes.join("; "),
                state.describe()
            ),
        )
        .with_remediation(
            "the ledger is rewritten on the next service start; if this repeats, the data folder \
             is being damaged or written by something else",
        );
    }

    if !present {
        return CheckResult::pass(
            ID,
            TITLE,
            format!(
                "no crash history at {}: the service has not run under this data folder yet",
                env.crash_state.display()
            ),
        );
    }

    let now = now_ms();
    if state.crash_loop_active() {
        return CheckResult::fail(
            ID,
            TITLE,
            format!(
                "{} unclean exits inside {} minutes with no clean shutdown in between ({}): the \
                 service is being restarted after dying, so protection is down between restarts \
                 and may never come up",
                state.unclean_within(now, CRASH_LOOP_WINDOW_MS),
                CRASH_LOOP_WINDOW_MS / 60_000,
                state.describe()
            ),
        )
        .with_remediation(
            "run `blackwall-svc --support-bundle <DIR>` and send that folder: it holds this \
             report, the SCM recovery state and the log tail; also check Services → BlackWall → \
             Event Viewer for the application error that killed it",
        );
    }

    let recent = state.unclean_within(now, HISTORY_WINDOW_MS);
    if recent > 0 {
        return CheckResult::warn(
            ID,
            TITLE,
            format!(
                "the service died {recent} time(s) in the last 24 hours without a restart loop \
                 ({}); a power loss or a forced kill looks like this",
                state.describe()
            ),
        )
        .with_remediation(format!(
            "if this repeats — {CRASH_LOOP_THRESHOLD} deaths inside {} minutes becomes a FAIL — \
             run `blackwall-svc --support-bundle <DIR>` and send it",
            CRASH_LOOP_WINDOW_MS / 60_000
        ));
    }

    CheckResult::pass(
        ID,
        TITLE,
        format!("{} ({})", state.describe(), env.crash_state.display()),
    )
}

/// 13. The firewall engine itself (Base Filtering Engine).
///
/// The checks above assume WFP works. This one asks whether anything is filtering at all:
/// with `BFE` stopped, Windows Firewall and BlackWall's host isolation are both inactive, and
/// the isolation check would otherwise report "no isolation recorded" while the truth is
/// "no firewall" (hardening wave 10).
///
/// `FAIL` only when protection really is off ([`crate::firewall::FirewallState::nothing_can_be_filtered`]),
/// `WARN` when the state could not be read — the rule KH-090 set for this report.
fn check_firewall_engine(env: &DoctorEnv) -> CheckResult {
    use crate::firewall::{self, FirewallState};

    const ID: &str = "firewall-engine";
    const TITLE: &str = "firewall engine (BFE)";
    let state = if env.is_windows() {
        firewall::query()
    } else {
        FirewallState::NotEvaluated
    };
    match state {
        FirewallState::Running => CheckResult::pass(
            ID,
            TITLE,
            "the Base Filtering Engine is running: Windows Firewall and BlackWall's WFP isolation are enforced",
        ),
        FirewallState::NotEvaluated => CheckResult::warn(
            ID,
            TITLE,
            "not evaluated: the Base Filtering Engine is Windows-only",
        ),
        FirewallState::Stopped { ref label } => CheckResult::fail(
            ID,
            TITLE,
            format!(
                "the Base Filtering Engine is {label}: no firewall filter is being enforced, BlackWall's host isolation included, so the machine is open on the network"
            ),
        )
        .with_remediation(
            "start it from an elevated prompt: `net start bfe` (and `sc config bfe start= auto` so it comes back after a reboot)",
        ),
        FirewallState::NotInstalled => CheckResult::fail(
            ID,
            TITLE,
            "the Base Filtering Engine service is not installed: no firewall filter can be enforced",
        )
        .with_remediation("repair the Windows filtering platform (run `sfc /scannow`); BlackWall cannot isolate the host without it"),
        FirewallState::Unknown { ref detail } => CheckResult::warn(
            ID,
            TITLE,
            format!("the firewall engine state could not be read: {detail}"),
        )
        .with_remediation(
            "run from an elevated prompt; if the SCM is unreachable, `sc query BFE` from a normal prompt says whether the service exists",
        ),
    }
}

/// 15. Who holds the two IPC pipe names (hardening wave 18).
///
/// Named pipes are first-come: whoever calls `CreateNamedPipeW` first owns the name, and one
/// name accepts instances from more than one process. Before this check a program that is not
/// the service could therefore be the only server of `\\.\pipe\BlackWallIPCControl` and
/// answer the tray with a snapshot that says "protected" — the tray's own identity check
/// (KH-132) refuses that answer, but nothing on the machine *said* it was happening. The
/// service now logs `ipc_pipe_squatted` at start-up and this check reports it to the user.
///
/// | lane state | status | why |
/// | :--- | :--- | :--- |
/// | free | PASS | nothing holds the name (the service is not running) |
/// | ours / another copy of the service | PASS | the name is served by this product |
/// | held, holder unreadable | WARN | the name is taken and nobody can say by whom |
/// | held by another program | FAIL | the tray must refuse that lane's answers, so the user cannot see or control protection through it |
///
/// FAIL is not "protection stopped": detection, freezing, dumps and WFP isolation never use
/// the pipe. It is "the window onto protection is being impersonated", which is exactly what
/// a user must be told about rather than shown a green shield over.
///
/// Hardening wave 20 adds a second source to the same check: the record the service writes
/// every minute ([`audit_view`]). A stranger that answered at 03:00 and left before this run
/// leaves nothing for a live probe to find, and it is exactly the thing the user is asking
/// about when they say "the tray would not talk to the service last night".
fn check_ipc_pipe(env: &DoctorEnv) -> CheckResult {
    const ID: &str = "ipc-pipe";
    const TITLE: &str = "IPC pipe ownership";

    if !env.is_windows() {
        return CheckResult::warn(ID, TITLE, "not evaluated: named pipes are Windows-only");
    }
    let probes = crate::pipe_probe::probe_lanes();
    if probes.is_empty() {
        return CheckResult::warn(ID, TITLE, "no pipe lane could be probed");
    }

    let mut worst = CheckStatus::Pass;
    let mut parts: Vec<String> = Vec::new();
    let mut remediation: Option<&'static str> = None;
    for probe in &probes {
        let (status, detail, hint) = lane_verdict(probe);
        worst = worst.max(status);
        parts.push(detail);
        if remediation.is_none() {
            remediation = hint;
        }
    }

    // Hardening wave 20: the live claim above is one question asked now. The service asks the
    // client's question every minute and records the answers, so the same check also reads
    // that record — the only way a stranger that answered at 03:00 and left before this run
    // is still visible here.
    let (audit_status, audit_detail) = audit_view(&env.data_dir, &probes, now_ms());
    worst = worst.max(audit_status);
    parts.push(audit_detail);
    if remediation.is_none() && audit_status != CheckStatus::Pass {
        remediation = Some(AUDIT_HINT);
    }

    let detail = parts.join("; ");
    let mut result = match worst {
        CheckStatus::Pass => CheckResult::pass(ID, TITLE, detail),
        CheckStatus::Warn => CheckResult::warn(ID, TITLE, detail),
        CheckStatus::Fail => CheckResult::fail(ID, TITLE, detail),
    };
    if let Some(hint) = remediation {
        result = result.with_remediation(hint);
    }
    result
}

/// What to do when the *audit* found the problem rather than the live probe.
const AUDIT_HINT: &str = "the service's own audit is in `ipc-lanes.json` in the data folder; \
                          `blackwall-svc --ipc-lane-audit` asks the same question again, and \
                          `blackwall-svc --support-bundle <DIR>` collects the record with the log";

/// How a lane audit record is read by the doctor (hardening wave 20).
///
/// Three facts decide it, in this order:
///
/// * **freshness** — a record older than three intervals (and a two-minute grace, for a slow
///   or suspended service) is not evidence about *now*;
/// * **an impostor** — fresh is `FAIL` (a stranger is answering this lane as the doctor runs),
///   stale is `WARN` for [`crate::pipe_audit::SQUAT_MEMORY_MS`] (it happened, and the lanes
///   are ours again);
/// * **an unreachable lane** — fresh `vacant`/`silent`/`unverified` is `WARN`: the tray cannot
///   show or control protection through it, which is what the live probe would also say, but
///   a record that disagrees with a live `service` answer is itself the news.
///
/// A missing record is not a complaint (a service that started a minute ago has not written
/// one yet); a **damaged** record is a `WARN`, because "I could not read the record" and
/// "there is no record" are different answers (KH-140).
pub(crate) fn audit_view(
    data_dir: &Path,
    live: &[crate::pipe_probe::LaneProbe],
    now: u64,
) -> (CheckStatus, String) {
    use crate::pipe_audit::{self, Verdict};

    let path = pipe_audit::path_in(data_dir);
    let (file, notes) = pipe_audit::load(&path);
    let Some(file) = file else {
        if notes.is_empty() {
            return (
                CheckStatus::Pass,
                "audit: no runtime record yet (the service writes one a minute after it starts)"
                    .to_string(),
            );
        }
        return (
            CheckStatus::Warn,
            format!(
                "audit: the runtime record could not be read ({})",
                notes.join("; ")
            ),
        );
    };

    let interval_ms = file.interval_s.max(1) * 1_000;
    let age = now.saturating_sub(file.updated_ms);
    let fresh = age <= interval_ms * 3 + 120_000;
    let live_serves_a_lane = live.iter().any(|probe| probe.state.is_service());

    let mut status = CheckStatus::Pass;
    let mut problems: Vec<String> = Vec::new();
    let mut summary: Vec<String> = Vec::new();

    for record in &file.lanes {
        let verdict = record.verdict_word();
        summary.push(format!(
            "{}={} {}/{}",
            record.lane, record.verdict, record.served, record.samples
        ));
        match verdict {
            Some(Verdict::Impostor) if fresh => {
                status = CheckStatus::Fail;
                problems.push(format!(
                    "the service recorded {} answering the {} lane at runtime ({} cycle(s), seen {})",
                    record
                        .holder_image
                        .clone()
                        .unwrap_or_else(|| "another program".to_string()),
                    record.lane,
                    record.cycles,
                    describe_age(age)
                ));
            }
            _ => {
                // A stranger that answered and left: the verdict is ours again, the record of
                // the sighting is not. This is the sentence a support engineer needs for "why
                // did the tray stop answering yesterday at three in the morning".
                let seen = record
                    .last_squat_ms
                    .map(|squat| now.saturating_sub(squat))
                    .filter(|seen| *seen <= pipe_audit::SQUAT_MEMORY_MS);
                if let Some(seen) = seen {
                    status = status.max(CheckStatus::Warn);
                    // Only an `ours` verdict proves the stranger left; `busy` can still be it.
                    let now_state = if verdict == Some(Verdict::Ours) {
                        "that lane is ours now".to_string()
                    } else {
                        format!("the latest check read that lane as {}", record.verdict)
                    };
                    problems.push(format!(
                        "another program ({}) answered the {} lane {}; {now_state}, \
                         so check whether that program is still installed",
                        record.last_squat_image.clone().unwrap_or_else(|| record
                            .last_squat_pid
                            .map(|pid| format!("pid {pid}"))
                            .unwrap_or_else(|| "unidentified".to_string())),
                        record.lane,
                        describe_age(seen)
                    ));
                }
                match verdict {
                    Some(verdict) if verdict.is_unreachable() && fresh => {
                        status = status.max(CheckStatus::Warn);
                        problems.push(format!(
                            "the service's own check found the {} lane {} ({} served, {} cycle(s), {})",
                            record.lane,
                            verdict.name(),
                            record.served,
                            record.cycles,
                            describe_age(age)
                        ));
                    }
                    Some(Verdict::Unverified) if fresh => {
                        status = status.max(CheckStatus::Warn);
                        problems.push(format!(
                            "the service's own check could not name the process behind the {} \
                             lane ({} cycle(s), {})",
                            record.lane,
                            record.cycles,
                            describe_age(age)
                        ));
                    }
                    _ => {}
                }
            }
        }
    }

    // A record that is too old to be about now, while the live probe sees this product on a
    // lane, means the audit itself stopped running: a suspended service, or a service too old
    // to audit at all (a wave-19 build upgraded in place).
    if !fresh && live_serves_a_lane && problems.is_empty() {
        status = status.max(CheckStatus::Warn);
        problems.push(format!(
            "the service has not audited its lanes since {} (the live probe still sees it on a \
             lane)",
            describe_age(age)
        ));
    }

    let mut detail = format!(
        "audit: {} ({} cycle(s), {}{})",
        summary.join(", "),
        file.cycles,
        describe_age(age),
        if file.interval_s == 0 {
            String::new()
        } else {
            format!(", every {} s", file.interval_s)
        }
    );
    // The history, not only the current verdict (wave 21). A sighting from Monday that the
    // current state no longer shows is exactly what this file was kept for: the user asking
    // "why did the tray stop answering" days later has one place to look.
    if !file.squats.is_empty() {
        let newest = file.squats.last();
        detail.push_str(&format!(
            "; {} sighting(s) on record{}",
            file.squats.len(),
            newest
                .map(|event| format!(
                    ", newest {} lane pid {} ({}) {}",
                    event.lane,
                    event.pid,
                    event.image,
                    describe_age(now.saturating_sub(event.at_ms))
                ))
                .unwrap_or_default()
        ));
    }
    if !problems.is_empty() {
        detail = format!("{} — {}", problems.join("; "), detail);
    }
    (status, detail)
}

/// The verdict for one lane, as status + sentence + hint.
///
/// Pure (it reads the probe, not the machine), so the whole table is exercised on Linux.
pub(crate) fn lane_verdict(
    probe: &crate::pipe_probe::LaneProbe,
) -> (CheckStatus, String, Option<&'static str>) {
    use crate::pipe_probe::LaneState;

    const IDENTIFY_HINT: &str = "run the check from an elevated prompt: identifying the holder \
                                 needs `PROCESS_QUERY_LIMITED_INFORMATION` on the service process";
    const SQUAT_HINT: &str = "find the program holding the name (`Get-Process -Id <pid>`) and \
                              remove it, then restart the service (`sc stop BlackWall` and \
                              `sc start BlackWall`); if it is unknown to you, scan the machine \
                              and send `blackwall-svc --support-bundle` to a support engineer";

    match probe.state {
        LaneState::Clear => (
            CheckStatus::Pass,
            format!(
                "{}: nothing holds {} (the service is not running)",
                probe.lane, probe.pipe
            ),
            None,
        ),
        LaneState::Ours => (
            CheckStatus::Pass,
            format!(
                "{}: served by this process (pid {})",
                probe.lane,
                probe
                    .holder
                    .as_ref()
                    .map(|holder| holder.pid.to_string())
                    .unwrap_or_else(|| "?".to_string())
            ),
            None,
        ),
        LaneState::Service => (
            CheckStatus::Pass,
            format!(
                "{}: served by {} — a copy of this product",
                probe.lane,
                probe
                    .holder
                    .as_ref()
                    .map(crate::pipe_probe::PipeHolder::describe)
                    .unwrap_or_else(|| "blackwall-svc.exe".to_string())
            ),
            None,
        ),
        LaneState::Unknown => (
            CheckStatus::Warn,
            format!(
                "{}: somebody holds {} but its identity could not be read ({})",
                probe.lane,
                probe.pipe,
                if probe.detail.is_empty() {
                    "no detail"
                } else {
                    &probe.detail
                }
            ),
            Some(IDENTIFY_HINT),
        ),
        LaneState::Impostor => (
            CheckStatus::Fail,
            format!(
                "{}: {} is served by another program — {} — so the tray refuses its answers and \
                 that lane cannot show or control protection",
                probe.lane,
                probe.pipe,
                probe
                    .holder
                    .as_ref()
                    .map(crate::pipe_probe::PipeHolder::describe)
                    .unwrap_or_else(|| "an unknown process".to_string())
            ),
            Some(SQUAT_HINT),
        ),
    }
}

/// Check 17 (Phase 4): are the Read-Canary honey-tokens deployed and intact, and is the read
/// tripwire live? (Task 4-2.3 / 4-5.3)
///
/// The honey-tokens (`*.bw_rcanary`) are deployed by the service on start. A tampered
/// honey-token (a link in its place, or a marker that is gone) is a `FAIL` — the tripwire
/// would not fire. A missing honey-token is a `WARN`; a host whose minifilter is not loaded
/// is a `WARN` too (`read-canary: driver not loaded, read tripwire passive`), because the
/// user-mode decoy watcher still protects the files. `--test-exfil-loopback-port` is a CI
/// hook that must be visible: it turns the result into a `WARN` naming the port.
fn check_read_canary(env: &DoctorEnv) -> CheckResult {
    const ID: &str = "read-canary";
    const TITLE: &str = "read canary";

    if !env.is_windows() {
        return CheckResult::warn(
            ID,
            TITLE,
            "not evaluated: Read-Canary tripwire is Windows-only",
        );
    }

    let mut present = 0usize;
    let mut missing = 0usize;
    let mut tampered: Vec<String> = Vec::new();
    for dir in &env.watch_dirs {
        for path in crate::canary_deploy::read_canary_paths(dir) {
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if blackwall_core::links::link_kind_of(&meta).is_some() => {
                    tampered.push(format!("{}: link", path.display()));
                }
                Ok(meta) if meta.is_file() => {
                    present += 1;
                    let marked = std::fs::read(&path)
                        .map(|bytes| {
                            bytes.starts_with(blackwall_core::READ_CANARY_MARKER.as_bytes())
                        })
                        .unwrap_or(false);
                    if !marked {
                        tampered.push(format!("{}: marker missing", path.display()));
                    }
                }
                _ => missing += 1,
            }
        }
    }

    if !tampered.is_empty() {
        return CheckResult::fail(
            ID,
            TITLE,
            format!(
                "honey-token integrity: {} ({present} intact)",
                tampered.join("; ")
            ),
        )
        .with_remediation(
            "remove the link/tampered file and restart blackwall-svc so the honey-tokens are redeployed",
        );
    }

    let driver_loaded = matches!(probe_kernel_port(), PortProbe::Connected);
    let loopback = env.test_exfil_loopback_port;
    if present == 0 {
        let detail = format!(
            "no Read-Canary honey-token is deployed in the protected folders (missing={missing}); read tripwire passive"
        );
        return CheckResult::warn(ID, TITLE, detail).with_remediation(
            "restart the BlackWall service: it deploys the honey-tokens on start",
        );
    }
    if !driver_loaded {
        let mut detail = "read-canary: driver not loaded, read tripwire passive".to_string();
        detail.push_str(&format!(
            "; {present} honey-token(s) deployed; {missing} missing",
        ));
        if let Some(port) = loopback {
            detail.push_str(&format!("; test exfil loopback port {port} active"));
        }
        return CheckResult::warn(ID, TITLE, detail);
    }
    let mut detail =
        format!("{present} honey-token(s) deployed, driver loaded, read tripwire live");
    if missing > 0 {
        detail.push_str(&format!("; {missing} missing"));
    }
    if let Some(port) = loopback {
        detail.push_str(&format!(
            "; test exfil loopback port {port} active (CI test hook)"
        ));
        return CheckResult::warn(ID, TITLE, detail)
            .with_remediation("unset --test-exfil-loopback-port for real service operation");
    }
    CheckResult::pass(ID, TITLE, detail)
}

/// 16. Did something other than this service edit `allowlist.json`? (hardening wave 19)
///
/// The service records an external edit in two places: a `allowlist_external_tamper` warning in
/// the log (which rotates) and `allowlist_tamper.json` beside the allowlist (which does not).
/// `--doctor` often runs days later, in a different process, on a support bundle — the log is
/// then a tail or gone, and this record is the answer to "was that file edited by something
/// that is not BlackWall?".
///
/// `WARN`, never `FAIL`, and that is a decision, not an oversight: the two things an external
/// edit can do are keep a program *out* of the allowlist (safe: it is scored normally) or put
/// a path *in* (adopted, exactly as a hand-written entry has always been — with no digest it
/// skips the detector, which is what the warning is for). Protection is working either way, so
/// this is something for the user to look at, not a broken machine.
fn check_allowlist_integrity(env: &DoctorEnv) -> CheckResult {
    use crate::allowlist::{load_tamper_ledger, tamper_path, TamperKind, TAMPER_WARN_WINDOW_MS};

    const ID: &str = "allowlist-integrity";
    const TITLE: &str = "allowlist edits";
    let ledger_path = tamper_path(&env.allowlist_file);
    let (ledger, notes) = load_tamper_ledger(&env.allowlist_file);

    if !notes.is_empty() {
        return CheckResult::warn(
            ID,
            TITLE,
            format!(
                "the tamper record could not be read ({}); edits to allowlist.json are no longer \
                 provable from here",
                notes.join("; ")
            ),
        )
        .with_remediation(
            "move the damaged record aside so the next edit is recorded again; the allowlist \
             itself is unaffected",
        );
    }

    let Some(last) = ledger.last_seen_ms() else {
        if !ledger_path.exists() {
            return CheckResult::pass(
                ID,
                TITLE,
                format!(
                    "no external edit of {} has been recorded (nothing wrote it but the service \
                     and `--allowlist-remove`) — the record is {}",
                    env.allowlist_file.display(),
                    ledger_path.display()
                ),
            );
        }
        return CheckResult::pass(
            ID,
            TITLE,
            format!("{} records no unauthorized edit", ledger_path.display()),
        );
    };

    let added = ledger
        .events
        .iter()
        .filter(|event| event.kind == TamperKind::Added)
        .count();
    let modified = ledger.events.len().saturating_sub(added);
    let digestless = ledger.digestless_additions();
    let age_ms = now_ms().saturating_sub(last);
    let age = describe_age(age_ms);
    let newest = ledger
        .events
        .iter()
        .max_by_key(|event| event.at_ms)
        .map(|event| event.summary())
        .unwrap_or_default();

    let detail = format!(
        "{added} addition(s) and {modified} changed entr(y/ies) in {} did not come from this \
         service ({digestless} addition(s) without a digest, which skip the detector for whatever \
         is at that path); newest edit {age}: {newest}",
        env.allowlist_file.display()
    );

    if age_ms > TAMPER_WARN_WINDOW_MS {
        return CheckResult::pass(
            ID,
            TITLE,
            format!("{detail} — older than the warning window"),
        );
    }

    CheckResult::warn(ID, TITLE, detail).with_remediation(
        "review the entries with `blackwall-svc --allowlist-remove <path>` for anything you did \
         not approve; a changed digest was already put back by the running service, so the other \
         binary stays blocked",
    )
}

/// "3 days" / "2 hours" / "just now", for the checks that report an age.
fn describe_age(age_ms: u64) -> String {
    let minutes = age_ms / 60_000;
    if minutes == 0 {
        return "just now".to_string();
    }
    if minutes < 60 {
        return format!("{minutes} minute(s) ago");
    }
    let hours = minutes / 60;
    if hours < 48 {
        return format!("{hours} hour(s) ago");
    }
    format!("{} day(s) ago", hours / 24)
}

/// 1. Kernel minifilter port.
fn check_kernel_port(env: &DoctorEnv) -> CheckResult {
    let probe = if env.is_windows() {
        probe_kernel_port()
    } else {
        PortProbe::Unsupported
    };
    match probe {
        PortProbe::Connected => CheckResult::pass(
            "kernel-port",
            "kernel minifilter port",
            r"\BlackWallFltPort reachable: the driver is loaded and filtering",
        ),
        PortProbe::NotLoaded => CheckResult::warn(
            "kernel-port",
            "kernel minifilter port",
            r"\BlackWallFltPort is absent: blackwall_flt.sys is not loaded, so pre-write blocking is off and the user-mode pipeline runs alone",
        )
        .with_remediation(
            "install the signed driver and load it: scripts/vm-test/driver-verify.ps1 (testsigning) or the MSI staging path",
        ),
        PortProbe::Unsupported => CheckResult::warn(
            "kernel-port",
            "kernel minifilter port",
            "not evaluated: this host has no minifilter (Windows only)",
        ),
        PortProbe::Failed(err) => CheckResult::fail(
            "kernel-port",
            "kernel minifilter port",
            format!("the port exists but the call failed: {err}"),
        )
        .with_remediation(
            "run the doctor as LocalSystem/Administrator; if it still fails, unload and reload the driver",
        ),
        PortProbe::TimedOut { budget_ms } => CheckResult::fail(
            "kernel-port",
            "kernel minifilter port",
            format!(
                "the driver did not answer within {budget_ms} ms: a loaded filter that is wedged holds every I/O until it is unloaded, so the doctor stopped waiting instead of hanging with it"
            ),
        )
        .with_remediation(
            "unload the driver (`fltmc unload blackwall_flt`) or reboot; if the machine also hangs on file I/O, that is the same wedge",
        ),
    }
}

/// How much of the end of one service log file the ETW check reads. The rotation threshold is
/// 8 MiB and the service keeps three rotated slots, so 32 MiB covers everything the logger can
/// hold even when it has not rotated yet.
const ETW_LOG_SCAN_BYTES: u64 = 32 * 1024 * 1024;
/// How recently the service log must have been written for its ETW lines to count as "now".
///
/// The service writes `etw_stats` every 10 s while its detection loop runs (even when ETW is
/// off), so a file untouched for two minutes is not being written by a running service loop.
const ETW_LOG_FRESH_WINDOW_MS: u64 = 120_000;

/// What the service's own log says about its ETW session.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EtwLogState {
    /// The newest state line is `etw_started` / `etw_restarted` and the active log is recent.
    Running {
        event: &'static str,
        stats: Option<String>,
        age_ms: u64,
    },
    /// The newest state line is `etw_unavailable`.
    Unavailable { detail: String },
    /// The newest state line is `etw_disabled` (`--no-etw`).
    Disabled { reason: String },
    /// The newest lifecycle line is `shutdown`: the last service run ended cleanly.
    Stopped,
    /// `etw_started` exists, but the log is older than [`ETW_LOG_FRESH_WINDOW_MS`].
    Stale { event: &'static str, age_ms: u64 },
    /// No usable evidence: no log, unreadable, or no ETW state line in the scanned tail.
    Unknown { reason: String },
}

/// The newest ETW state carried by one scanned log chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EtwLogFinding {
    Running {
        event: &'static str,
        stats: Option<String>,
    },
    Unavailable {
        detail: String,
    },
    Disabled {
        reason: String,
    },
    Stopped,
}

/// Reads the service log (and its rotated slots) from newest to oldest and answers what the
/// service itself last recorded about its ETW session.
fn etw_log_state(log_file: Option<&Path>, now_ms: u64) -> EtwLogState {
    let Some(active) = log_file else {
        return EtwLogState::Unknown {
            reason: "no service log is configured for this run".to_string(),
        };
    };
    let metadata = match std::fs::metadata(active) {
        Ok(metadata) => metadata,
        Err(err) => {
            return EtwLogState::Unknown {
                reason: format!(
                    "the service log at {} cannot be read ({err})",
                    active.display()
                ),
            }
        }
    };
    if !metadata.is_file() {
        return EtwLogState::Unknown {
            reason: format!("{} is not a regular file", active.display()),
        };
    }
    let age_ms = modified_age_ms(&metadata, now_ms);
    let mut candidates = vec![active.to_path_buf()];
    let keep = blackwall_core::retention::RetentionPolicy::default().log_keep;
    for slot in 1..=keep {
        candidates.push(blackwall_core::retention::slot_path(active, slot));
    }
    for candidate in candidates {
        let text = match read_log_tail(&candidate, ETW_LOG_SCAN_BYTES) {
            Ok(Some(text)) => text,
            Ok(None) => continue,
            Err(reason) => {
                return EtwLogState::Unknown {
                    reason: format!(
                        "the service log at {} cannot be read ({reason})",
                        candidate.display()
                    ),
                }
            }
        };
        let Some(finding) = scan_etw_log(&text) else {
            continue;
        };
        return match finding {
            EtwLogFinding::Running { event, stats } => {
                if age_ms <= ETW_LOG_FRESH_WINDOW_MS {
                    EtwLogState::Running {
                        event,
                        stats,
                        age_ms,
                    }
                } else {
                    EtwLogState::Stale { event, age_ms }
                }
            }
            EtwLogFinding::Unavailable { detail } => EtwLogState::Unavailable { detail },
            EtwLogFinding::Disabled { reason } => EtwLogState::Disabled { reason },
            EtwLogFinding::Stopped => EtwLogState::Stopped,
        };
    }
    EtwLogState::Unknown {
        reason: format!(
            "the service log at {} has no etw_started / etw_unavailable / etw_disabled line (last write {})",
            active.display(),
            describe_age(age_ms)
        ),
    }
}

/// Milliseconds since `metadata` was last written, never negative.
fn modified_age_ms(metadata: &std::fs::Metadata, now_ms: u64) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| now_ms.saturating_sub(duration.as_millis() as u64))
        .unwrap_or(0)
}

/// Reads at most `max_bytes` from the end of `path`.
///
/// `Ok(None)` is "no such file", a link is refused like every other diagnostic read, and when
/// the budget starts mid-file the first fragment line is dropped so a half line is never mistaken
/// for a log event.
fn read_log_tail(path: &Path, max_bytes: u64) -> Result<Option<String>, String> {
    use std::io::{Read, Seek, SeekFrom};

    match blackwall_core::links::link_at(path) {
        Ok(Some(kind)) => {
            return Err(format!(
                "{}: a {} is not followed",
                path.display(),
                kind.name()
            ))
        }
        Ok(None) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.to_string()),
    }
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.to_string()),
    };
    let len = file.metadata().map_err(|err| err.to_string())?.len();
    let start = len.saturating_sub(max_bytes);
    if start > 0 {
        file.seek(SeekFrom::Start(start))
            .map_err(|err| err.to_string())?;
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|err| err.to_string())?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if start == 0 {
        return Ok(Some(text));
    }
    match text.find('\n') {
        Some(offset) => Ok(Some(text[offset + 1..].to_string())),
        None => Ok(None),
    }
}

/// Scans a chunk from its newest line backwards: the first state-changing line wins, and the
/// newest `etw_stats` line above it becomes the counter summary.
fn scan_etw_log(text: &str) -> Option<EtwLogFinding> {
    let mut stats: Option<String> = None;
    for line in text.lines().rev() {
        let Some(event) = log_event_name(line) else {
            continue;
        };
        match event {
            "etw_started" => {
                return Some(EtwLogFinding::Running {
                    event: "etw_started",
                    stats,
                })
            }
            "etw_restarted" => {
                return Some(EtwLogFinding::Running {
                    event: "etw_restarted",
                    stats,
                })
            }
            "etw_unavailable" => {
                return Some(EtwLogFinding::Unavailable {
                    detail: log_field(line, "detail").unwrap_or_else(|| "no detail".to_string()),
                })
            }
            "etw_disabled" => {
                return Some(EtwLogFinding::Disabled {
                    reason: log_field(line, "reason").unwrap_or_else(|| "--no-etw".to_string()),
                })
            }
            "shutdown" => return Some(EtwLogFinding::Stopped),
            "etw_stats" if stats.is_none() => stats = summarize_etw_stats(line),
            _ => {}
        }
    }
    None
}

/// The event name from one `[svc] ... msg="event" ...` line.
fn log_event_name(line: &str) -> Option<&str> {
    let needle = "msg=\"";
    let start = line.find(needle)? + needle.len();
    let rest = &line[start..];
    let end = rest.find('"').unwrap_or(rest.len());
    Some(&rest[..end])
}

/// One `key=value` or `key="value with spaces"` field from a log line.
fn log_field(line: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=");
    let mut from = 0usize;
    while let Some(offset) = line[from..].find(&needle) {
        let at = from + offset;
        if at == 0 || line.as_bytes()[at - 1] == b' ' {
            let rest = &line[at + needle.len()..];
            if let Some(quoted) = rest.strip_prefix('"') {
                let end = quoted.find('"').unwrap_or(quoted.len());
                return Some(quoted[..end].to_string());
            }
            let end = rest.find(' ').unwrap_or(rest.len());
            return Some(rest[..end].to_string());
        }
        from = at + needle.len();
    }
    None
}

/// `pushed=… attributed=… tracked_objects=…` from an `etw_stats` line.
fn summarize_etw_stats(line: &str) -> Option<String> {
    let mut parts = Vec::new();
    for key in ["pushed", "attributed", "tracked_objects"] {
        if let Some(value) = log_field(line, key) {
            parts.push(format!("{key}={value}"));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

/// 2. ETW real-time session.
///
/// Elevated: the precondition text the doctor has always reported (it can open a session).
/// Standard user: this process cannot open the `Kernel-Process` session, and does not have to —
/// the LocalSystem service owns the session that actually captures telemetry. The check then
/// reports the service's own state (SCM) and the service's own log (`etw_started`, `etw_stats`,
/// `etw_unavailable`, `etw_disabled`, `shutdown`), so a healthy service is a PASS instead of a
/// false FAIL about the doctor's token:
///
/// | service state | service log | status |
/// | :--- | :--- | :--- |
/// | running | `etw_started`/`etw_restarted`, log written within 2 min | PASS |
/// | running | `etw_unavailable` | FAIL — telemetry really is down |
/// | running | `etw_disabled` or nothing recent | WARN — cannot confirm without elevation |
/// | stopped / not installed / unknown | any | WARN — nothing is capturing ETW right now (or unknown) |
fn check_etw(env: &DoctorEnv) -> CheckResult {
    const ID: &str = "etw";
    const TITLE: &str = "ETW telemetry";
    const ELEVATED_HINT: &str = r#"run from an elevated prompt: Start-Process blackwall-svc -Verb RunAs -ArgumentList "--doctor""#;

    if !env.is_windows() {
        return CheckResult::warn(ID, TITLE, "not evaluated: ETW is Windows-only");
    }
    if env.elevated {
        return CheckResult::pass(
            ID,
            TITLE,
            "elevated token: the Kernel-Process / Kernel-File real-time session can be opened (the service logs etw_started)",
        );
    }

    let log = etw_log_state(env.log_file.as_deref(), now_ms());
    let log_line = |event: &str, stats: &Option<String>, age_ms: u64| {
        format!(
            "the service log shows {event}{} (last write {})",
            stats
                .as_deref()
                .map(|stats| format!(" and etw_stats {stats}"))
                .unwrap_or_default(),
            describe_age(age_ms)
        )
    };

    match log {
        EtwLogState::Running {
            event,
            stats,
            age_ms,
        } => {
            let evidence = log_line(event, &stats, age_ms);
            match &env.service_state {
                ServiceState::Running => CheckResult::pass(
                    ID,
                    TITLE,
                    format!(
                        "the BlackWall service is running; {evidence}; this diagnostic process is not elevated, so it skipped opening its own Kernel-Process session — the service's LocalSystem session is the one that captures telemetry"
                    ),
                ),
                ServiceState::NotEvaluated | ServiceState::Unknown { .. } => CheckResult::pass(
                    ID,
                    TITLE,
                    format!(
                        "{}; {evidence}; this diagnostic process is not elevated, so it skipped its own ETW open — the service's own log is the evidence",
                        service_state_sentence(&env.service_state)
                    ),
                ),
                other => CheckResult::warn(
                    ID,
                    TITLE,
                    format!(
                        "{}; {evidence} — start the service or run the doctor elevated to confirm the ETW session",
                        service_state_sentence(other)
                    ),
                )
                .with_remediation(ELEVATED_HINT),
            }
        }
        EtwLogState::Unavailable { detail } => match &env.service_state {
            ServiceState::Running => CheckResult::fail(
                ID,
                TITLE,
                format!(
                    "the BlackWall service is running, but the newest ETW line in its log is etw_unavailable ({detail}): the Kernel-Process / Kernel-File session is not being captured, so kernel telemetry is down"
                ),
            )
            .with_remediation(
                "check the service log, then restart the service; to inspect ETW directly from this process, run the doctor from an elevated prompt: Start-Process blackwall-svc -Verb RunAs -ArgumentList \"--doctor\"",
            ),
            other => CheckResult::warn(
                ID,
                TITLE,
                format!(
                    "{}; its log's newest ETW line is etw_unavailable ({detail})",
                    service_state_sentence(other)
                ),
            )
            .with_remediation(ELEVATED_HINT),
        },
        EtwLogState::Disabled { reason } => CheckResult::warn(
            ID,
            TITLE,
            format!(
                "the service is configured with ETW disabled (etw_disabled: {reason}): only the user-mode watcher and the decoys are running; this non-elevated diagnostic process cannot open a Kernel-Process session itself"
            ),
        )
        .with_remediation(
            "remove `--no-etw` from the service command line and restart it to restore the Kernel-Process / Kernel-File telemetry",
        ),
        EtwLogState::Stopped => match &env.service_state {
            ServiceState::Running => CheckResult::warn(
                ID,
                TITLE,
                "the SCM reports the BlackWall service is running, but its service log ends with shutdown — run the doctor elevated to check the ETW session directly",
            )
            .with_remediation(ELEVATED_HINT),
            other => CheckResult::warn(
                ID,
                TITLE,
                format!(
                    "{}; its service log ends with shutdown, so no ETW session is being captured right now (this non-elevated diagnostic process cannot open one itself)",
                    service_state_sentence(other)
                ),
            )
            .with_remediation(
                "start the service from an elevated prompt (`net start BlackWall`) and run the doctor again",
            ),
        },
        EtwLogState::Stale { event, age_ms } => CheckResult::warn(
            ID,
            TITLE,
            format!(
                "{}; the service log's newest ETW line is {event}, but the log was last written {} (older than {} minutes): a running service writes etw_stats every 10 s, so this log does not confirm an ETW session right now",
                service_state_sentence(&env.service_state),
                describe_age(age_ms),
                ETW_LOG_FRESH_WINDOW_MS / 60_000
            ),
        )
        .with_remediation(ELEVATED_HINT),
        EtwLogState::Unknown { reason } => {
            let (detail, remediation) = match &env.service_state {
                ServiceState::NotRunning { label } => (
                    format!(
                        "the BlackWall service is {label}; {reason}; this non-elevated diagnostic process cannot open a Kernel-Process session itself"
                    ),
                    format!(
                        "start the service from an elevated prompt: `net start BlackWall` (then run the doctor again), or {ELEVATED_HINT}"
                    ),
                ),
                ServiceState::NotInstalled => (
                    format!(
                        "no BlackWall service is installed on this host; {reason}; a non-elevated diagnostic process cannot open a Kernel-Process session itself"
                    ),
                    "install BlackWall (the MSI registers and starts the service), or run the doctor from an elevated prompt: Start-Process blackwall-svc -Verb RunAs -ArgumentList \"--doctor\"".to_string(),
                ),
                ServiceState::Running => (
                    format!(
                        "the BlackWall service is running, but {reason}; a non-elevated diagnostic process cannot open the session itself to check directly"
                    ),
                    ELEVATED_HINT.to_string(),
                ),
                ServiceState::Unknown { detail } => (
                    format!("the SCM service state could not be read ({detail}); {reason}"),
                    ELEVATED_HINT.to_string(),
                ),
                ServiceState::NotEvaluated => (
                    format!(
                        "the SCM service state was not evaluated here; {reason}; a non-elevated diagnostic process cannot open a Kernel-Process session itself"
                    ),
                    ELEVATED_HINT.to_string(),
                ),
            };
            CheckResult::warn(ID, TITLE, detail).with_remediation(remediation)
        }
    }
}

/// 3. `intel.db` integrity, schema version and concurrency — **as the service is running it**.
///
/// Two questions, one check, because to the user they are one answer:
///
/// * is the file on disk sound? ([`check_intel_db_file`], five outcomes for five responses)
/// * and is the service that is running right now actually using it? The service leaves
///   `intel_degraded.json` beside the database while it protects without its store (hardening
///   wave 15); a PASS on a file that the service could not open would be a lie about protection.
fn check_intel_db(env: &DoctorEnv) -> CheckResult {
    let base = check_intel_db_file(env);
    let intel_dir = env
        .intel_db
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    match crate::intel::inspect_degraded_marker(&intel_dir) {
        crate::intel::DegradedMarker::Degraded(degraded) => with_degraded_note(base, &degraded),
        crate::intel::DegradedMarker::Missing => base,
        crate::intel::DegradedMarker::Unreadable(detail) => {
            with_unreadable_marker_note(base, &intel_dir, &detail)
        }
    }
}

/// Adds "a marker is there and I cannot read it" to whatever the file check answered.
///
/// Hardening wave 22: this file used to be read with `read_to_string(..).ok()?`, so an
/// unreadable marker was indistinguishable from no marker at all — the doctor could print a
/// green intel check while a service was running in degraded mode with a marker standing
/// beside the database saying so (or while the marker itself had been replaced by four
/// gigabytes of something else). The status never goes *down* from a FAIL, and a sound file
/// becomes a WARN: an unreadable marker is a fact the user has to be told.
fn with_unreadable_marker_note(base: CheckResult, intel_dir: &Path, detail: &str) -> CheckResult {
    let mut annotated = base;
    if annotated.status == CheckStatus::Pass {
        annotated.status = CheckStatus::Warn;
    }
    annotated.detail = format!(
        "{} — the degradation marker at {} cannot be read ({detail}), so this check cannot say \
         whether the running service is protecting with or without its IOC store",
        annotated.detail,
        crate::intel::degraded_marker_path(intel_dir).display()
    );
    if annotated.remediation.is_none() {
        annotated.remediation = Some(
            "restart the service (`sc stop BlackWall` and `sc start BlackWall`): a healthy start \
             removes the marker; if it comes back, the database is failing again"
                .to_string(),
        );
    }
    annotated
}

/// Adds what the running service cannot do to whatever the file check answered.
///
/// The status never goes *down* from a FAIL, and a sound file becomes a WARN rather than a
/// PASS: "your IOC lookups are off until you restart" is exactly the kind of thing a user has
/// to be told, and the doctor is where they look (KH-090).
fn with_degraded_note(base: CheckResult, degraded: &crate::intel::Degraded) -> CheckResult {
    let mut annotated = base;
    if annotated.status == CheckStatus::Pass {
        annotated.status = CheckStatus::Warn;
    }
    annotated.detail = format!(
        "{} — the running service is in degraded intel mode ({}): behavioural, canary, ETW and \
         kernel protection are still on, IOC lookups and rule scans of suspicious files are not",
        annotated.detail,
        degraded.summary()
    );
    if annotated.remediation.is_none() {
        annotated.remediation = Some(
            "repair the file with `blackwall-svc --doctor --fix`, then restart the service \
             (`sc stop BlackWall` and `sc start BlackWall`) — the marker is removed by the next \
             healthy start"
                .to_string(),
        );
    }
    annotated
}

/// 3a. The database file itself.
fn check_intel_db_file(env: &DoctorEnv) -> CheckResult {
    use blackwall_intel::db::{
        quarantine_and_rebuild, quick_check, rebuild_schema, DbHealth, BUSY_TIMEOUT_MS,
    };
    const ID: &str = "intel-db";
    const TITLE: &str = "threat-intel database";

    match quick_check(&env.intel_db) {
        DbHealth::Ok => CheckResult::pass(
            ID,
            TITLE,
            format!("PRAGMA quick_check: ok ({})", env.intel_db.display()),
        ),
        DbHealth::Missing => CheckResult::warn(
            ID,
            TITLE,
            format!(
                "no database yet at {} (created on first start; detection runs from an empty set meanwhile)",
                env.intel_db.display()
            ),
        ),
        // Not a defect: the write lock belongs to another BlackWall process, and waiting is
        // the correct answer. Reported so the user knows why the detail is missing.
        // Not a defect: another process (the service, a feed sync, a backup tool) holds the
        // file. Calling that "corrupt" is how a doctor destroys a good database.
        DbHealth::Busy(detail) => CheckResult::warn(
            ID,
            TITLE,
            format!(
                "another process is using {} ({detail}): nothing was read and nothing was changed",
                env.intel_db.display()
            ),
        )
        .with_remediation(format!(
            "nothing to do — every connection waits up to {BUSY_TIMEOUT_MS} ms for the lock; re-run --doctor when the sync, the service or the other program is done"
        )),
        DbHealth::SchemaNewer { found } => {
            let detail = format!(
                "{} was written by a newer BlackWall (schema {found} > {}): this build cannot read it",
                env.intel_db.display(),
                blackwall_intel::db::SCHEMA_VERSION
            );
            if !env.repair {
                return CheckResult::fail(ID, TITLE, detail).with_remediation(
                    "update BlackWall to the version that wrote this database, or re-run without --no-repair to move it aside and rebuild it from the feed",
                );
            }
            match quarantine_and_rebuild(&env.intel_db, &stamp()) {
                Ok(backup) => CheckResult::warn(ID, TITLE, detail).with_fix(format!(
                    "FIXED: moved the newer database aside to {} and rebuilt an empty one; the IOC set returns with the next feed sync",
                    backup.display()
                )),
                Err(err) => CheckResult::fail(
                    ID,
                    TITLE,
                    format!("{detail}; the rebuild failed: {err}"),
                )
                .with_remediation(
                    "stop the service, move the database aside yourself, then start it again",
                ),
            }
        }
        DbHealth::MissingTables(tables) => {
            let detail = format!(
                "{} is missing {}",
                env.intel_db.display(),
                tables.join(", ")
            );
            if !env.repair {
                return CheckResult::fail(ID, TITLE, detail)
                    .with_remediation("re-run without --no-repair to recreate the missing tables (no row is touched)");
            }
            match rebuild_schema(&env.intel_db) {
                Ok(()) => CheckResult::warn(ID, TITLE, detail).with_fix(
                    "FIXED: recreated the missing table(s) with CREATE TABLE IF NOT EXISTS; every stored indicator was kept",
                ),
                Err(err) => CheckResult::fail(
                    ID,
                    TITLE,
                    format!("{detail}; recreating them failed: {err}"),
                )
                .with_remediation("stop the service, then re-run --doctor"),
            }
        }
        DbHealth::Corrupt(reason) => {
            if !env.repair {
                return CheckResult::fail(
                    ID,
                    TITLE,
                    format!("corrupt ({}): {reason}", env.intel_db.display()),
                )
                .with_remediation("re-run without --no-repair to quarantine it and rebuild");
            }
            match quarantine_and_rebuild(&env.intel_db, &stamp()) {
                Ok(backup) => CheckResult::warn(
                    ID,
                    TITLE,
                    format!(
                        "was corrupt ({reason}); a fresh database was created at {}",
                        env.intel_db.display()
                    ),
                )
                .with_fix(format!("FIXED: moved the corrupt file to {}", backup.display())),
                Err(err) => CheckResult::fail(
                    ID,
                    TITLE,
                    format!("corrupt and the rebuild failed: {err}"),
                )
                .with_remediation(
                    "stop the service, move the database aside yourself, then start it again",
                ),
            }
        }
    }
}

/// 4. `allowlist.json` and `registry.json` validity.
fn check_config_json(env: &DoctorEnv) -> CheckResult {
    let mut problems: Vec<String> = Vec::new();
    let mut actions: Vec<String> = Vec::new();
    let mut checked = 0usize;

    // allowlist.json: `{"version":1,"entries":[...]}`.
    match inspect_allowlist(&env.allowlist_file) {
        JsonState::Missing => {}
        JsonState::Valid(entries) => {
            checked += 1;
            let _ = entries;
        }
        JsonState::Corrupt(reason) => {
            checked += 1;
            if env.repair {
                match quarantine(&env.allowlist_file, &stamp()) {
                    Ok(backup) => {
                        let body = br#"{"version":1,"entries":[]}"#;
                        match std::fs::write(&env.allowlist_file, body) {
                            Ok(()) => {
                                actions.push(format!(
                                    "re-initialised the allowlist after moving the corrupt file to {}",
                                    backup.display()
                                ));
                                problems.push(format!("allowlist.json was corrupt ({reason})"));
                            }
                            Err(err) => problems.push(format!(
                                "allowlist.json is corrupt ({reason}) and could not be rewritten: {err}"
                            )),
                        }
                    }
                    Err(err) => problems.push(format!(
                        "allowlist.json is corrupt ({reason}) and could not be moved aside: {err}"
                    )),
                }
            } else {
                problems.push(format!("allowlist.json is corrupt ({reason})"));
            }
        }
    }

    // registry.json: the decoy watchdog registry.
    match inspect_registry(&env.decoy_registry) {
        JsonState::Missing => {}
        JsonState::Valid(entries) => {
            checked += 1;
            let _ = entries;
        }
        JsonState::Corrupt(reason) => {
            checked += 1;
            if env.repair {
                match quarantine(&env.decoy_registry, &stamp()) {
                    Ok(backup) => {
                        match blackwall_core::decoy::write_registry(&env.decoy_registry, &[], now_ms()) {
                            Ok(()) => {
                                actions.push(format!(
                                    "reset the decoy registry after moving the corrupt file to {}",
                                    backup.display()
                                ));
                                problems.push(format!("registry.json was corrupt ({reason})"));
                            }
                            Err(err) => problems.push(format!(
                                "registry.json is corrupt ({reason}) and could not be rewritten: {err}"
                            )),
                        }
                    }
                    Err(err) => problems.push(format!(
                        "registry.json is corrupt ({reason}) and could not be moved aside: {err}"
                    )),
                }
            } else {
                problems.push(format!("registry.json is corrupt ({reason})"));
            }
        }
    }

    if problems.is_empty() {
        return CheckResult::pass(
            "config-json",
            "configuration files",
            if checked == 0 {
                "no allowlist.json or registry.json yet (both are optional and created on demand)"
                    .to_string()
            } else {
                format!("{checked} configuration file(s) parse cleanly")
            },
        );
    }

    let mut result = if actions.is_empty() {
        CheckResult::fail("config-json", "configuration files", problems.join("; "))
            .with_remediation(
                "re-run without --no-repair to quarantine the file and re-initialise it",
            )
    } else {
        // Repaired: the damage is gone, but the user should know a file was replaced.
        CheckResult::warn("config-json", "configuration files", problems.join("; "))
    };
    if !actions.is_empty() {
        result = result.with_fix(actions.join("; "));
    }
    result
}

enum JsonState {
    Missing,
    Valid(usize),
    Corrupt(String),
}

fn inspect_allowlist(path: &Path) -> JsonState {
    // `robust` first: a byte-order mark is a formatting detail, and the repair path below
    // *moves the file aside and rewrites it empty* — so misreading a BOM as corruption would
    // throw away the user's answered false positives. The read has the same size ceiling the
    // service uses (wave 21): a `--doctor` is run on a machine whose state is in question, and
    // a huge `allowlist.json` must not be loaded into memory here either. Refusing it is also
    // what makes the repair path below keep it: the file is moved aside, never deleted.
    let artifact = match blackwall_core::robust::read_artifact_text_limited(
        path,
        crate::allowlist::MAX_ALLOWLIST_BYTES,
    ) {
        Ok(artifact) => artifact,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return JsonState::Missing,
        Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
            let bytes = std::fs::metadata(path).map(|data| data.len()).unwrap_or(0);
            return JsonState::Corrupt(format!(
                "the file is {bytes} bytes, larger than the {} byte limit this build reads",
                crate::allowlist::MAX_ALLOWLIST_BYTES
            ));
        }
        Err(err) => {
            return JsonState::Corrupt(blackwall_core::robust::describe_io_error(&err));
        }
    };
    let text = artifact.text;
    let value = match blackwall_core::robust::parse_json(&text) {
        Ok(value) => value,
        Err(problem) => return JsonState::Corrupt(problem.describe()),
    };
    match value
        .get("entries")
        .and_then(|entries| entries.as_array())
        .map(|entries| entries.len())
    {
        Some(count) => JsonState::Valid(count),
        None => JsonState::Corrupt("the document has no 'entries' array".to_string()),
    }
}

fn inspect_registry(path: &Path) -> JsonState {
    if !path.exists() {
        return JsonState::Missing;
    }
    match blackwall_core::decoy::read_registry(path) {
        Ok(decoys) => JsonState::Valid(decoys.len()),
        Err(reason) => JsonState::Corrupt(reason),
    }
}

/// Renames `path` to `<name>.corrupt-<stamp>`; never deletes.
fn quarantine(path: &Path, stamp: &str) -> std::io::Result<PathBuf> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "config.json".to_string());
    let backup = path.with_file_name(format!("{name}.corrupt-{stamp}"));
    std::fs::rename(path, &backup)?;
    Ok(backup)
}

/// 5. Korean font for the dashboard.
fn check_font(env: &DoctorEnv) -> CheckResult {
    const CANDIDATES: [&str; 3] = ["malgun.ttf", "malgunbd.ttf", "gulim.ttc"];
    let mut found = Vec::new();
    for candidate in CANDIDATES {
        let path = env.fonts_dir.join(candidate);
        if path.is_file() {
            found.push(path);
        }
    }
    let preferred = env.fonts_dir.join("malgun.ttf");
    if preferred.is_file() {
        return CheckResult::pass(
            "font",
            "dashboard font",
            format!("{} is available", preferred.display()),
        );
    }
    if let Some(alternative) = found.first() {
        return CheckResult::warn(
            "font",
            "dashboard font",
            format!(
                "malgun.ttf is missing; the dashboard will fall back to {}",
                alternative.display()
            ),
        )
        .with_remediation("install the Korean language pack (`malgun.ttf`) for the intended look");
    }
    CheckResult::warn(
        "font",
        "dashboard font",
        format!(
            "no Korean font under {}; the dashboard falls back to its built-in Latin font and Korean labels show as boxes",
            env.fonts_dir.display()
        ),
    )
    .with_remediation("install the Korean language pack so %WINDIR%\\Fonts\\malgun.ttf exists")
}

/// What the doctor's own write probe of `%ProgramData%\BlackWall` found.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DataDirWrite {
    /// The probe file was created and removed.
    Writable,
    /// The folder refused the probe with access denied while this run is a standard-user
    /// Windows process: `%ProgramData%\BlackWall` is SYSTEM/Administrators full and Users
    /// read-only by design (hardening wave 12), so the refusal says nothing is wrong here.
    SkippedNotElevated { error: String },
    /// The folder cannot be created or written for a reason that is a real fault.
    Unavailable { detail: String },
}

/// A write-probe error on Windows from a standard-user process is the folder's design, not a
/// fault: every other combination (elevated, non-Windows, a different error) is a problem.
fn classify_data_dir_write_error(env: &DoctorEnv, err: &std::io::Error) -> DataDirWrite {
    if env.is_windows() && !env.elevated && err.kind() == std::io::ErrorKind::PermissionDenied {
        DataDirWrite::SkippedNotElevated {
            error: err.to_string(),
        }
    } else {
        DataDirWrite::Unavailable {
            detail: format!("{} is not writable: {err}", env.data_dir.display()),
        }
    }
}

/// Creates the data folder if missing and writes (then removes) a probe file in it.
fn probe_data_dir_write(env: &DoctorEnv) -> DataDirWrite {
    if let Err(err) = std::fs::create_dir_all(&env.data_dir) {
        return DataDirWrite::Unavailable {
            detail: format!("{} cannot be created: {err}", env.data_dir.display()),
        };
    }
    let probe = env
        .data_dir
        .join(format!(".doctor-probe-{}", std::process::id()));
    match std::fs::write(&probe, b"blackwall") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            DataDirWrite::Writable
        }
        Err(err) => classify_data_dir_write_error(env, &err),
    }
}

/// 6. Data directory permissions and decoy integrity.
///
/// A standard user cannot write into `%ProgramData%\BlackWall` on purpose (wave 12), so the
/// write probe is skipped for a non-elevated Windows run rather than reported as a broken
/// folder; the verdict then comes from what is still readable (the decoys and the watchdog
/// health) plus whether the service that owns the folder is running. An elevated process that
/// is refused, or any other error, is still a FAIL.
fn check_data_dir(env: &DoctorEnv) -> CheckResult {
    let write = probe_data_dir_write(env);
    check_data_dir_with(env, write)
}

/// The data-folder verdict for a given write-probe result, split out so the standard-user skip
/// is tested on any platform without needing an ACL-restricted folder.
fn check_data_dir_with(env: &DoctorEnv, write: DataDirWrite) -> CheckResult {
    // Decoy integrity: the four canonical decoys must exist in every watch folder and
    // still hold their pristine bytes. A decoy whose content changed is evidence, not a
    // configuration error, so it is a WARN.
    let mut total = 0usize;
    let mut missing = Vec::new();
    let mut modified = Vec::new();
    for directory in &env.watch_dirs {
        for spec in default_set() {
            total += 1;
            let path = directory.join(spec.file_name());
            match std::fs::read(&path) {
                Ok(bytes) => {
                    let pristine = blackwall_core::canary::generate_content(spec);
                    if bytes != pristine {
                        modified.push(path.display().to_string());
                    }
                }
                Err(_) => missing.push(path.display().to_string()),
            }
        }
    }

    if let DataDirWrite::Unavailable { detail } = &write {
        return CheckResult::fail("data-dir", "data directory", detail.clone()).with_remediation(
            "grant SYSTEM and Administrators full control of %ProgramData%\\BlackWall (the installer does this)",
        );
    }

    let skipped_error = match &write {
        DataDirWrite::Writable => None,
        DataDirWrite::SkippedNotElevated { error } => Some(error.as_str()),
        DataDirWrite::Unavailable { .. } => unreachable!("handled above"),
    };
    let service_running = env.service_state == ServiceState::Running;

    let mut detail = match skipped_error {
        Some(error) => {
            let state = if service_running {
                "; the BlackWall service is running".to_string()
            } else {
                format!("; {}", service_state_sentence(&env.service_state))
            };
            format!(
                "{} exists; this non-elevated diagnostic process cannot write to it ({error}), so the write probe was skipped — the folder is SYSTEM/Administrators-writable and Users read-only by design{state}; {}/{} decoys intact in {} watch folder(s)",
                env.data_dir.display(),
                total - missing.len() - modified.len(),
                total,
                env.watch_dirs.len()
            )
        }
        None => format!(
            "{} is writable; {}/{} decoys intact in {} watch folder(s)",
            env.data_dir.display(),
            total - missing.len() - modified.len(),
            total,
            env.watch_dirs.len()
        ),
    };
    if !missing.is_empty() {
        detail.push_str(&format!(
            "; {} decoy(s) missing (deployed at service start-up)",
            missing.len()
        ));
    }
    if !modified.is_empty() {
        detail.push_str(&format!(
            "; {} decoy(s) differ from the pristine content: {}",
            modified.len(),
            modified.join(", ")
        ));
    }

    // The decoy *watchdog's* own state (issue #7): a decoy that keeps ending on its own is not
    // a kill attempt, and the service records why beside the registry. A missing file only
    // means the service has not run its watchdogs since this data folder was created.
    let health_path = env
        .decoy_registry
        .with_file_name(crate::watchdog::HEALTH_FILE);
    let mut watchdog_warn = false;
    match blackwall_core::decoy::read_health(&health_path) {
        Ok(None) => {}
        Ok(Some(health)) => {
            let (line, warn) = describe_decoy_watchdog(&health, now_ms());
            watchdog_warn = warn;
            detail.push_str(&format!("; {line}"));
        }
        Err(problem) => {
            watchdog_warn = true;
            detail.push_str(&format!(
                "; {} could not be read ({problem})",
                health_path.display()
            ));
        }
    }

    if !modified.is_empty() || !missing.is_empty() || watchdog_warn {
        return CheckResult::warn("data-dir", "data directory", detail).with_remediation(
            "start the service once so it deploys the decoys; a changed decoy means something wrote to it (check the quarantine folder)",
        );
    }
    if skipped_error.is_some() && !service_running {
        let remediation = match &env.service_state {
            ServiceState::NotRunning { .. } => {
                "start the BlackWall service (`net start BlackWall` from an elevated prompt); the write probe is skipped only because this diagnostic process is not elevated".to_string()
            }
            ServiceState::NotInstalled => {
                "install BlackWall (the MSI creates the data folder and locks it to SYSTEM/Administrators), or run the doctor from an elevated prompt".to_string()
            }
            _ => {
                "check that the BlackWall service is running, or run the doctor from an elevated prompt to verify the data folder's write access".to_string()
            }
        };
        return CheckResult::warn("data-dir", "data directory", detail)
            .with_remediation(remediation);
    }
    CheckResult::pass("data-dir", "data directory", detail)
}

/// How long a self-exit stays worth a WARN: long enough to cover the backoff and the breaker.
const DECOY_FAILURE_WINDOW_MS: u64 = 10 * 60 * 1000;

/// One sentence about the decoy watchdog, and whether the reader should worry (issue #7).
///
/// The service keeps one decoy alive and replaces it; what the doctor must say out loud is
/// whether the decoy is running, and when it is not, *why* — a start-up failure the host
/// causes is the user's to fix, and it is not a kill attempt on their machine.
fn describe_decoy_watchdog(
    health: &blackwall_core::decoy::DecoyHealthFile,
    now_ms: u64,
) -> (String, bool) {
    let live = health.decoys.len();
    let mut line = format!(
        "decoy watchdog: {live}/{} alive, {} replacement(s), {} kill attempt(s)",
        health.target, health.restarts, health.kills
    );
    let Some(last) = &health.last_exit else {
        return (line, false);
    };
    let age = describe_age(now_ms.saturating_sub(last.at_ms));
    if health.suspended {
        return (
            format!(
                "{line}; suspended after {} decoy(s) ended on their own — last: {} ({age}); retrying every {} min (a decoy that cannot run here is not a kill attempt)",
                health.consecutive_failures,
                last.detail,
                crate::watchdog::SUSPENDED_RETRY_MS / 60_000,
            ),
            true,
        );
    }
    if last.suspected_pid.is_none() && last.kind != "terminated" {
        let warn = now_ms.saturating_sub(last.at_ms) <= DECOY_FAILURE_WINDOW_MS;
        let waiting = health
            .next_restart_at_ms
            .map(|at| describe_wait(at.saturating_sub(now_ms)))
            .unwrap_or_else(|| "unknown".to_string());
        line.push_str(&format!(
            "; last decoy ended on its own ({}), next replacement in {waiting}",
            last.detail
        ));
        return (line, warn);
    }
    if let Some(pid) = last.suspected_pid {
        line.push_str(&format!("; last decoy was killed by pid {pid} ({age})"));
    }
    (line, false)
}

/// A wait a reader can check against a clock: seconds below a minute, minutes above it.
fn describe_wait(wait_ms: u64) -> String {
    if wait_ms < 1_000 {
        return format!("{wait_ms} ms");
    }
    if wait_ms < 60_000 {
        return format!("{:.1} s", wait_ms as f64 / 1_000.0);
    }
    format!("{} min", wait_ms / 60_000)
}

/// 7. Signed driver staging.
fn check_driver_staging(env: &DoctorEnv) -> CheckResult {
    let driver = env.driver_dir.join("blackwall_flt.sys");
    if !driver.is_file() {
        return CheckResult::warn(
            "driver-staging",
            "signed driver staging",
            format!(
                "no blackwall_flt.sys in {}: the MSI was built without -DriverDir, so only user-mode protection is installed",
                env.driver_dir.display()
            ),
        )
        .with_remediation(
            "rebuild the MSI with installer/build-msi.ps1 -DriverDir <build output> to stage the driver",
        );
    }

    let size = std::fs::metadata(&driver)
        .map(|meta| meta.len())
        .unwrap_or(0);
    let verdict = whitelist::verify_authenticode(&driver);
    let signature = match verdict {
        whitelist::Verdict::Signed => "signed",
        whitelist::Verdict::Unsigned => "unsigned",
        whitelist::Verdict::Unknown => "unverified",
    };
    match verdict {
        whitelist::Verdict::Signed => CheckResult::pass(
            "driver-staging",
            "signed driver staging",
            format!(
                "{} is staged ({size} bytes) and its Authenticode signature verifies",
                driver.display()
            ),
        ),
        whitelist::Verdict::Unsigned => CheckResult::fail(
            "driver-staging",
            "signed driver staging",
            format!(
                "{} is staged ({size} bytes) but unsigned: Windows will refuse to load it",
                driver.display()
            ),
        )
        .with_remediation(
            "sign it with driver/sign-driver.ps1 and rebuild the MSI, or install a WHQL build",
        ),
        whitelist::Verdict::Unknown => {
            if env.is_windows() {
                CheckResult::warn(
                    "driver-staging",
                    "signed driver staging",
                    format!(
                        "{} is staged ({size} bytes) but the signature could not be read ({signature})",
                        driver.display()
                    ),
                )
                .with_remediation("re-run as Administrator so WinVerifyTrust can read the chain")
            } else {
                CheckResult::warn(
                    "driver-staging",
                    "signed driver staging",
                    format!(
                        "{} exists ({size} bytes); the signature cannot be verified on this host",
                        driver.display()
                    ),
                )
            }
        }
    }
}

/// File name of the service image, for the "is a live service holding this folder?" test.
const SERVICE_IMAGE: &str = if cfg!(windows) {
    "blackwall-svc.exe"
} else {
    "blackwall-svc"
};

/// Who might still own a leftover isolation.
///
/// `--doctor` may only clean an isolation nobody owns. A service that is alive with this
/// data folder may be *enforcing* the freeze the user asked for, and lifting it behind their
/// back would open the network again at the worst possible moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IsolationOwner {
    /// The pid the marker names, when it is alive and runs the service image.
    pub marker_service_pid: Option<u32>,
    /// A live service holds this data folder (from the instance lock).
    pub lock_service_pid: Option<u32>,
}

impl IsolationOwner {
    /// The live service that may own the isolation, if any.
    pub(crate) fn live_pid(&self) -> Option<u32> {
        self.lock_service_pid.or(self.marker_service_pid)
    }
}

/// Reads the instance lock and says which pid holds this data folder, if one does.
pub(crate) fn live_lock_holder(env: &DoctorEnv) -> Option<u32> {
    use blackwall_core::singleton::{self, InstanceRecord};

    let config = crate::config::ServiceConfig::for_maintenance(&CliOptions {
        quarantine_dir: Some(env.quarantine_root.clone()),
        ..CliOptions::default()
    });
    let path = crate::instance::lock_path(&config);
    let text = blackwall_core::robust::read_artifact_text(&path).ok()?;
    let record = InstanceRecord::parse(&text.text).ok()?;
    match crate::instance::process_image(record.pid) {
        Some(image) if singleton::same_image(&image, SERVICE_IMAGE) => Some(record.pid),
        _ => None,
    }
}

/// 8. Host isolation left behind by a previous run, and the filters it left behind.
///
/// The WFP filters live in a dynamic session and die with the process, but three cases leave
/// them behind or leave the *intent* behind: a service that was killed while isolated, a
/// session held by a process this build knows nothing about, and a marker whose owner died.
/// With a repair enabled (`--doctor`, not `--no-repair`) the doctor now performs the same
/// cleanup `--unisolate` does — but only when no live service owns this data folder — and
/// says `FIXED` in the report.
fn check_isolation_state(env: &DoctorEnv) -> CheckResult {
    use crate::isolation::{FilterPurger, IsolationMarker, MarkerRead, PlatformPurger};

    let marker = IsolationMarker::new(&env.quarantine_root);
    let read = marker.read();
    let owner = IsolationOwner {
        marker_service_pid: match &read {
            MarkerRead::Active(state)
                if crate::instance::process_image(state.service_pid).is_some_and(|image| {
                    blackwall_core::singleton::same_image(&image, SERVICE_IMAGE)
                }) =>
            {
                Some(state.service_pid)
            }
            _ => None,
        },
        lock_service_pid: live_lock_holder(env),
    };
    let purger: &dyn FilterPurger = &PlatformPurger;
    check_isolation_state_with(env, &marker, read, &owner, purger)
}

/// The decision itself, with the purger injected so the whole table is testable on Linux.
pub(crate) fn check_isolation_state_with(
    env: &DoctorEnv,
    marker: &crate::isolation::IsolationMarker,
    read: crate::isolation::MarkerRead,
    owner: &IsolationOwner,
    purger: &dyn crate::isolation::FilterPurger,
) -> CheckResult {
    use crate::isolation::MarkerRead;

    const ID: &str = "isolation-state";
    const TITLE: &str = "host isolation state";

    match &read {
        MarkerRead::Missing => match stray_filter_state(env, owner, purger) {
            StrayState::Nothing => CheckResult::pass(
                ID,
                TITLE,
                format!(
                    "no isolation recorded at {} and no BlackWall filter is installed",
                    marker.path().display()
                ),
            ),
            StrayState::NotEvaluated(detail) => CheckResult::pass(
                ID,
                TITLE,
                format!("no isolation recorded at {} ({detail})", marker.path().display()),
            ),
            StrayState::OwnedByLiveService(pid) => CheckResult::warn(
                ID,
                TITLE,
                format!(
                    "no marker, but BlackWall filters belong to the live service (pid {pid}): nothing was changed"
                ),
            ),
            StrayState::Found(count) if !env.repair => CheckResult::warn(
                ID,
                TITLE,
                format!(
                    "{count} BlackWall filter(s) are installed with no isolation marker and no live service: they are stale"
                ),
            )
            .with_remediation(
                "re-run without --no-repair to remove them, or run `blackwall-svc --unisolate`",
            ),
            StrayState::Found(count) => match purger.purge(false) {
                Ok(outcome) => CheckResult::warn(
                    ID,
                    TITLE,
                    format!(
                        "no marker, but {count} stale BlackWall filter(s) were installed; FIXED — removed {} and the sub-layer",
                        outcome.removed()
                    ),
                )
                .with_fix(format!(
                    "FIXED: removed {} stale BlackWall filter(s) that no service owned",
                    outcome.removed()
                )),
                Err(detail) => CheckResult::fail(
                    ID,
                    TITLE,
                    format!("{count} stale BlackWall filter(s) could not be removed: {detail}"),
                )
                .with_remediation("run `blackwall-svc --unisolate` from an elevated prompt"),
            },
        },
        MarkerRead::Active(state) if !state.active => {
            // A marker written just before it was deleted: the isolation is over, the file is
            // residue.
            if !env.repair {
                return CheckResult::pass(
                    ID,
                    TITLE,
                    format!(
                        "the marker at {} records a finished isolation and is left for you to remove",
                        marker.path().display()
                    ),
                );
            }
            match marker.clear() {
                Ok(_) => CheckResult::pass(
                    ID,
                    TITLE,
                    format!(
                        "the marker at {} recorded a finished isolation",
                        marker.path().display()
                    ),
                )
                .with_fix("FIXED: removed the finished-isolation marker"),
                Err(err) => CheckResult::warn(
                    ID,
                    TITLE,
                    format!(
                        "the marker at {} records a finished isolation but could not be removed: {}",
                        marker.path().display(),
                        blackwall_core::robust::describe_io_error(&err)
                    ),
                ),
            }
        }
        stale => {
            let description = match &read {
                MarkerRead::Active(state) => format!(
                    "a previous run (pid {}, reason {}, {} s ago) isolated the host",
                    state.service_pid,
                    state.reason,
                    state.age_ms(now_ms()) / 1000
                ),
                MarkerRead::Damaged { detail } => format!(
                    "the isolation marker at {} is unreadable ({detail}), so any BlackWall filter counts as stale",
                    marker.path().display()
                ),
                MarkerRead::Missing => String::new(),
            };
            let _ = stale;

            if let Some(pid) = owner.live_pid() {
                return CheckResult::warn(
                    ID,
                    TITLE,
                    format!(
                        "{description}: a live BlackWall service (pid {pid}) is holding this data folder, so nothing was changed"
                    ),
                )
                .with_remediation(
                    "lift it deliberately: the tray's host-isolation button, or `blackwall-svc --unisolate`",
                );
            }

            if !env.repair {
                return CheckResult::warn(ID, TITLE, format!("{description}: nothing was changed"))
                    .with_remediation(
                        "re-run without --no-repair to remove the leftover filters and the marker, or run `blackwall-svc --unisolate`",
                    );
            }

            // Hardening wave 22: an unreadable marker is *moved aside* before the escape that
            // deletes it. This is the only path in the product that removes a file it could not
            // read, and the bytes we could not parse (four gigabytes of them, a document from
            // another program, a marker cut off mid-write) may be the only trace of what wrote
            // them (KH-143). Moving it first is what makes that true for a file so large the
            // escape could not have copied it: the rename costs nothing.
            //
            // The cleanup itself is unchanged — stale filters are still removed, and if this
            // process is not elevated the escape says so and the marker is already waiting
            // beside its old name for `--unisolate`.
            let preserved = if matches!(&read, MarkerRead::Damaged { .. }) {
                blackwall_core::robust::preserve_aside(marker.path(), "corrupt")
            } else {
                None
            };
            let preserved_name = preserved.as_ref().map(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().to_string())
                    .unwrap_or_default()
            });
            let preserved_note = match &preserved_name {
                Some(name) => format!(" (unreadable marker kept aside as {name})"),
                None => String::new(),
            };
            let report = crate::isolation::run_escape_with(
                marker,
                purger,
                env.elevated,
                false,
                now_ms(),
                &crate::firewall::query(),
            );
            let marker_words = match (&preserved_name, report.marker_cleared) {
                (Some(name), _) => format!("moved aside as {name}"),
                (None, true) => "cleared".to_string(),
                (None, false) => "kept".to_string(),
            };
            match report.status.as_str() {
                "clean" => CheckResult::warn(
                    ID,
                    TITLE,
                    format!(
                        "{description}: FIXED — removed {} filter(s); the marker was {marker_words}",
                        report.filters_removed
                    ),
                )
                .with_fix(format!(
                    "FIXED: removed {} stale BlackWall filter(s); the isolation marker was {marker_words}",
                    report.filters_removed
                )),
                "not_elevated" => CheckResult::warn(
                    ID,
                    TITLE,
                    format!(
                        "{description}: not cleaned because this process is not elevated{preserved_note}"
                    ),
                )
                .with_remediation(
                    "run from an elevated prompt (Start-Process blackwall-svc -Verb RunAs -ArgumentList '--doctor'), or run `blackwall-svc --unisolate` elevated — that is the same cleanup and it never needs the service",
                ),
                _ => CheckResult::fail(
                    ID,
                    TITLE,
                    format!(
                        "{description}: the cleanup did not finish ({}): {}{preserved_note}",
                        report.status,
                        report.errors.join("; ")
                    ),
                )
                .with_remediation(
                    "run `blackwall-svc --unisolate` from an elevated prompt; it never needs the service to be running",
                ),
            }
        }
    }
}

/// What an unowned, marker-less host looks like.
enum StrayState {
    /// No BlackWall filter anywhere.
    Nothing,
    /// The check could not run here (no WFP on this host, or no Administrator).
    NotEvaluated(String),
    /// Filters exist and belong to a live service.
    OwnedByLiveService(u32),
    /// Filters exist and nothing owns them.
    Found(usize),
}

/// Asks the engine (read-only) whether BlackWall filters exist without a marker.
fn stray_filter_state(
    env: &DoctorEnv,
    owner: &IsolationOwner,
    purger: &dyn crate::isolation::FilterPurger,
) -> StrayState {
    if !env.is_windows() {
        return StrayState::NotEvaluated("WFP filters are Windows-only".to_string());
    }
    if !env.elevated {
        return StrayState::NotEvaluated("enumerating WFP filters needs Administrator".to_string());
    }
    match purger.purge(true) {
        Ok(outcome) if outcome.filter_ids.is_empty() => StrayState::Nothing,
        Ok(outcome) => match owner.lock_service_pid {
            Some(pid) => StrayState::OwnedByLiveService(pid),
            None => StrayState::Found(outcome.filter_ids.len()),
        },
        Err(detail) => StrayState::NotEvaluated(detail),
    }
}

/// 9. Long-run budget: logs, incident folders and free space.
fn check_retention(env: &DoctorEnv) -> CheckResult {
    use crate::hygiene;

    let config = crate::config::ServiceConfig::for_maintenance(&CliOptions {
        quarantine_dir: Some(env.quarantine_root.clone()),
        intel_dir: env.intel_db.parent().map(Path::to_path_buf),
        allowlist_file: Some(env.allowlist_file.clone()),
        log_file: env.log_file.clone(),
        ..CliOptions::default()
    });
    let policy = hygiene::policy();
    let quota = hygiene::quota_summary(&config, env.log_file.as_deref());

    if quota.disk_low(&policy) {
        return CheckResult::warn(
            "retention",
            "long-run storage",
            format!("the volume is nearly full: {}", quota.describe(&policy)),
        )
        .with_remediation(
            "free disk space (or emptier quarantine folders) so the next incident can still write its dump",
        );
    }
    if quota.over_quota(&policy) {
        return CheckResult::warn(
            "retention",
            "long-run storage",
            format!(
                "the quarantine is over its budget and will be pruned oldest-first: {}",
                quota.describe(&policy)
            ),
        )
        .with_action(
            "the service prunes on start-up and every 6 hours; `--prune-only` does it now",
        );
    }
    CheckResult::pass(
        "retention",
        "long-run storage",
        format!("within budget: {}", quota.describe(&policy)),
    )
}

/// 10. Is another BlackWall service protecting this data folder right now?
fn check_startup_lock(env: &DoctorEnv) -> CheckResult {
    use blackwall_core::singleton::{self, InstanceRecord};

    let config = crate::config::ServiceConfig::for_maintenance(&CliOptions {
        quarantine_dir: Some(env.quarantine_root.clone()),
        ..CliOptions::default()
    });
    let path = crate::instance::lock_path(&config);
    if !path.is_file() {
        return CheckResult::pass(
            "startup-lock",
            "service instance lock",
            format!("no service holds this data folder ({})", path.display()),
        );
    }
    let text = match blackwall_core::robust::read_artifact_text(&path) {
        Ok(text) => text,
        Err(err) => {
            return CheckResult::warn(
                "startup-lock",
                "service instance lock",
                format!("the lock at {} cannot be read: {err}", path.display()),
            )
            .with_remediation("a stale lock is reclaimed automatically at the next start")
        }
    };
    match InstanceRecord::parse(&text.text) {
        Ok(record) => match crate::instance::process_image(record.pid) {
            Some(image) if singleton::same_image(&image, &record.image) => CheckResult::pass(
                "startup-lock",
                "service instance lock",
                format!("pid {} holds this data folder ({image})", record.pid),
            ),
            _ => CheckResult::warn(
                "startup-lock",
                "service instance lock",
                format!(
                    "the lock names pid {}, which is no longer running: it is reclaimed at the next start",
                    record.pid
                ),
            ),
        },
        Err(reason) => CheckResult::warn(
            "startup-lock",
            "service instance lock",
            format!("the lock at {} is unreadable ({reason})", path.display()),
        )
        .with_remediation("unreadable locks are reclaimed automatically at the next start"),
    }
}

/// 11. The installed YARA rule bundle.
///
/// Is the rule set the updater installed the one the service will actually compile, and can
/// the installation heal itself?
///
/// Six outcomes need six different answers, and none of them may be "silently degraded":
///
/// | state | status | repair |
/// | :--- | :--- | :--- |
/// | no bundle at all (fresh install) | WARN | none: the built-in rules are the design |
/// | bundle compiles | PASS | fill in a missing `.good` copy (so the next bad update can heal) |
/// | bundle present but will not compile | FAIL | copy `.good` over it, or move it aside |
/// | bundle compiles, no `.good` copy | WARN | copy the active bundle to `<active>.good` |
/// | a rollback happened | WARN | report when, why and where the rejected bundle went |
/// | corrupt audit document | FAIL | the digest contract is what catches a tampered bundle |
///
/// The check is deliberately *not* the same code path as `load_active_bundle` for the read:
/// a doctor that rolls back while merely describing the machine is a doctor that changes what
/// it is measuring. The rollback is only run when `--repair` is on, and the result is then
/// re-measured so the report describes the state the run left behind (KH-079).
fn check_intel_rules(env: &DoctorEnv) -> CheckResult {
    use blackwall_intel::updater::{ensure_last_known_good, inspect_rule_set, load_active_bundle};

    const ID: &str = "intel-rules";
    const TITLE: &str = "YARA rule bundle";

    let mut state = inspect_rule_set(&env.rules_root);
    let mut fixed_actions: Vec<String> = Vec::new();

    // A fresh install has no bundle: that is the shipped state, not a fault.
    if !state.has_active {
        let detail = if state.has_good {
            format!(
                "no active bundle at {} but a last known good copy exists: the built-in rules are in force until the next update or restart",
                env.rules_root.display()
            )
        } else {
            format!(
                "no installed rule bundle at {}: the built-in synthetic rules are in force (normal before the first feed update)",
                env.rules_root.display()
            )
        };
        let result = if state.has_good {
            CheckResult::warn(ID, TITLE, detail)
        } else {
            CheckResult::pass(ID, TITLE, detail)
        };
        return result.with_remediation(
            "nothing to do — a signed feed update installs a bundle; run `blackwall-svc --intel-rules-check <intel dir>` to see what a start-up would load",
        );
    }

    // The active bundle does not compile. This is the state the updater and the start-up
    // rollback exist to prevent, so it is a failure: whatever the user installed is not
    // running, and every YARA rule they downloaded is inert.
    if let Err(reason) = &state.active {
        if !env.repair {
            return CheckResult::fail(
                ID,
                TITLE,
                format!(
                    "the installed bundle at {} does not compile ({reason}); the built-in rules are in force",
                    env.rules_root.display()
                ),
            )
            .with_remediation(
                "re-run without --no-repair: the doctor restores the last known good bundle, or moves the broken one aside",
            );
        }

        if state.has_good {
            // The start-up path: compile `.good`, copy it over the active directory, record
            // the rollback next to the rule set. Run through the real loader so the doctor
            // proves the same code the service will use, not a parallel implementation.
            let load = load_active_bundle(&env.rules_root);
            if load.engine.is_some() && load.source == blackwall_intel::BundleSource::LastGood {
                fixed_actions.push(format!(
                    "restored the last known good bundle over {} ({})",
                    env.rules_root.display(),
                    reason
                ));
                state = inspect_rule_set(&env.rules_root);
            } else {
                return CheckResult::fail(
                    ID,
                    TITLE,
                    format!(
                        "neither the installed bundle nor the last known good copy loads ({}); the built-in rules are in force",
                        load.warnings.join("; ")
                    ),
                )
                .with_remediation(
                    "the next signed feed update replaces the bundle; keep the folder for a post-mortem",
                );
            }
        } else {
            // No good copy, so nothing can be restored. Move the broken directory aside (kept
            // for the post-mortem, never deleted) so the next bundle starts from a clean
            // folder and a start-up stops failing the same way.
            match std::fs::rename(
                &env.rules_root,
                env.rules_root
                    .with_file_name(format!("rules.failed-{}", stamp())),
            ) {
                Ok(()) => {
                    fixed_actions.push(format!(
                        "moved the broken bundle at {} aside ({reason}); the built-in rules are in force until the next update",
                        env.rules_root.display()
                    ));
                    state = inspect_rule_set(&env.rules_root);
                }
                Err(error) => {
                    return CheckResult::fail(
                        ID,
                        TITLE,
                        format!(
                            "the broken bundle could not be moved aside ({error}); the built-in rules are in force"
                        ),
                    )
                    .with_remediation("stop the service and re-run, or delete the folder by hand after keeping a copy");
                }
            }
        }
    }

    // The bundle is healthy. A missing last-known-good copy is not a fault today, but it is
    // the difference between "the next bad update self-heals" and "the next bad update leaves
    // the user on the built-in rules", so it is worth a repair. A copy that is *there* and
    // does not compile is worse than a missing one — the rollback reaches for it and fails —
    // and it is repaired the same way (wave 21: existence is not the question).
    if state.active.is_ok() && state.good.is_err() && env.repair {
        let was_broken = state.has_good;
        match ensure_last_known_good(&env.rules_root) {
            Ok(copy) if copy.changed() => {
                fixed_actions.push(if copy.repaired {
                    format!(
                        "replaced the last known good copy at {} (it did not compile, so a bad \
                         update could not have rolled back); the broken copy was kept{}",
                        blackwall_intel::updater::good_root_for(&env.rules_root).display(),
                        copy.kept_at
                            .as_ref()
                            .map(|path| format!(" at {}", path.display()))
                            .unwrap_or_default()
                    )
                } else {
                    format!(
                        "copied the verified bundle to {} so the next bad update can roll back",
                        blackwall_intel::updater::good_root_for(&env.rules_root).display()
                    )
                });
                state = inspect_rule_set(&env.rules_root);
            }
            Ok(_) => {}
            Err(error) => fixed_actions.push(format!(
                "could not {} the last known good copy ({error})",
                if was_broken { "replace" } else { "create" }
            )),
        }
    }

    let mut detail = describe_rule_state(&state);
    if let Some(rollback) = &state.rollback {
        detail.push_str("; ");
        detail.push_str(&describe_rollback(rollback, &env.rules_root));
    }
    if !state.failed_dirs.is_empty() {
        detail.push_str(&format!(
            "; {} rejected bundle(s) kept for a post-mortem under {}",
            state.failed_dirs.len(),
            env.rules_root.parent().unwrap_or(&env.rules_root).display()
        ));
    }

    let whispers = match state.rollback {
        Some(Err(_)) => Some("the rollback record is unreadable: the installation healed itself but what it refused is not on the record"),
        _ if !state.has_good => Some("there is no last known good copy yet: a bad bundle would leave the built-in rules in force until the next update"),
        _ if state.good.is_err() => Some("the last known good copy does not compile: a bad bundle would leave the built-in rules in force until the next update"),
        _ => None,
    };

    if !fixed_actions.is_empty() {
        let mut result = CheckResult::warn(ID, TITLE, detail).with_fix(fixed_actions.join("; "));
        if let Some(whisper) = whispers {
            result = result.with_remediation(whisper);
        }
        return result;
    }
    match whispers {
        Some(whisper) => CheckResult::warn(ID, TITLE, detail).with_remediation(whisper),
        None => CheckResult::pass(ID, TITLE, detail),
    }
}

/// One sentence about the bundle, from the measured state.
fn describe_rule_state(state: &blackwall_intel::updater::RuleSetState) -> String {
    let good = match (&state.has_good, &state.good) {
        (false, _) => "absent".to_string(),
        (true, Ok(rules)) => format!("present ({rules} rule(s))"),
        (true, Err(reason)) => format!("present but does not compile ({reason})"),
    };
    match &state.active {
        Ok(rules) => format!(
            "the installed bundle at {} compiles ({rules} rule(s)); last known good={good}",
            state.active_root.display()
        ),
        Err(reason) => format!(
            "the installed bundle at {} does not compile ({reason})",
            state.active_root.display()
        ),
    }
}

/// One sentence about the rollback record.
fn describe_rollback(
    rollback: &Result<blackwall_intel::updater::RollbackRecord, String>,
    rules_root: &Path,
) -> String {
    match rollback {
        Ok(record) => format!(
            "a rollback is on the record ({}; reason: {}; {})",
            stamp_to_text(record.at),
            one_line(&record.reason),
            record.describe()
        ),
        Err(reason) => format!(
            "the rollback record at {} cannot be read ({reason})",
            blackwall_intel::updater::rollback_file_for(rules_root).display()
        ),
    }
}

fn one_line(text: &str) -> String {
    text.replace(['\r', '\n'], " ").trim().to_string()
}

/// Unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (UTC), for a record the user has to place in time.
///
/// A rollback the user cannot date is a rollback they cannot connect to the update they ran.
fn stamp_to_text(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let time = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        time / 3_600,
        (time % 3_600) / 60,
        time % 60
    )
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 → (year, month, day).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// How the doctor reaches the Service Control Manager.
///
/// The same shape the check needs (`query` then, maybe, `reapply`), separated from the Win32
/// calls so every branch is a unit test on any host.
pub trait RecoveryBackend {
    /// What the SCM holds for this service.
    fn query(&self, service_name: &str) -> crate::scm_hardening::RecoveryQuery;
    /// Re-applies the recovery plan (the `--repair` pass).
    fn reapply(&self, service_name: &str) -> Result<(), String>;
}

/// The real SCM (Windows), or "not this platform".
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformRecovery;

impl RecoveryBackend for PlatformRecovery {
    fn query(&self, service_name: &str) -> crate::scm_hardening::RecoveryQuery {
        crate::scm_hardening::query(service_name)
    }

    fn reapply(&self, service_name: &str) -> Result<(), String> {
        crate::scm_hardening::reapply(service_name)
    }
}

/// 12. Does the SCM still restart the service the way BlackWall asks it to?
///
/// The installer writes the ladder once, and after that the SCM — not the MSI — owns it. `sc
/// failure`, a repair, a group policy or a tampered registry can quietly replace it with the
/// SCM default (three restarts, non-zero exits ignored), which is exactly the configuration a
/// service that crashes four times leaves the machine unprotected with. This check asks the
/// SCM what it holds, compares it against [`crate::scm_hardening::RecoveryPlan::blackwall`],
/// and re-applies the plan when the run was asked to repair.
///
/// Status choice, in one place: a **drift is WARN, not FAIL**. The service is protecting the
/// machine right now; what is degraded is what happens *after a fourth crash*, and the repair
/// is one idempotent call that the service also makes itself at every start. A FAIL here would
/// turn `--doctor` red on a healthy installation whose ladder was edited months ago, and a
/// red doctor that is not an emergency is a red doctor nobody reads (KH-090).
fn check_service_recovery(env: &DoctorEnv, recovery: &dyn RecoveryBackend) -> CheckResult {
    use crate::scm_hardening::{RecoveryPlan, RecoveryQuery, SERVICE_NAME};

    const ID: &str = "service-recovery";
    const TITLE: &str = "service restart recovery (SCM)";

    let plan = RecoveryPlan::blackwall();
    let command = plan.sc_command(SERVICE_NAME);

    match recovery.query(SERVICE_NAME) {
        RecoveryQuery::WindowsOnly => CheckResult::warn(
            ID,
            TITLE,
            format!(
                "not evaluated (windows_only): the SCM recovery configuration exists only on \
                 Windows; this build asks for {}",
                plan.ladder_text()
            ),
        )
        .with_remediation(
            "on the Windows host, `blackwall-svc --service-hardening --verify` reads the \
             SCM back and re-applies this ladder",
        ),
        RecoveryQuery::NotInstalled => CheckResult::warn(
            ID,
            TITLE,
            format!(
                "not evaluated (not_installed): no {SERVICE_NAME} service is registered on this \
                 host, so the SCM holds no failure actions; a console run applies nothing"
            ),
        )
        .with_remediation(
            "install the MSI (the service applies the ladder at every start), or run \
             `blackwall-svc --service-hardening` after registering it by hand",
        ),
        RecoveryQuery::Unreadable(reason) => CheckResult::warn(
            ID,
            TITLE,
            format!("the SCM configuration could not be read: {reason}"),
        )
        .with_remediation(
            "run the doctor from an elevated prompt (or as LocalSystem) so the service \
             configuration can be queried: `sc.exe qfailure BlackWall`",
        ),
        RecoveryQuery::Configured(observed) if observed.matches(&plan) => CheckResult::pass(
            ID,
            TITLE,
            format!(
                "the SCM holds the restart ladder ({}), reset {}s, non-zero exit codes count as \
                 failures",
                observed.ladder_text(),
                observed.reset_period_secs
            ),
        ),
        RecoveryQuery::Configured(observed) => {
            let difference = observed.difference(&plan);

            // Repairing needs both an intent and the right: writing failure actions needs
            // SERVICE_CHANGE_CONFIG, which a standard user does not have. Re-applying
            // per user would either fail or, worse, half-succeed.
            if !env.repair {
                return CheckResult::warn(
                    ID,
                    TITLE,
                    format!(
                        "the SCM holds a weaker recovery configuration than BlackWall asks \
                         for: {difference}"
                    ),
                )
                .with_remediation(
                    "run `blackwall-svc --service-hardening` (Administrator) to re-apply it, or \
                     `--doctor --repair`",
                );
            }
            if !env.elevated {
                return CheckResult::warn(
                    ID,
                    TITLE,
                    format!(
                        "the SCM holds a weaker recovery configuration than BlackWall asks \
                         for: {difference}"
                    ),
                )
                .with_remediation(
                    "re-applying it needs an elevated prompt (Administrator): `blackwall-svc \
                     --service-hardening`, or run the doctor elevated with --repair",
                );
            }

            match recovery.reapply(SERVICE_NAME) {
                // The report has to describe the state the run left behind, not the state it
                // found, so the SCM is asked again instead of assuming the write took.
                Ok(()) => match recovery.query(SERVICE_NAME) {
                    RecoveryQuery::Configured(after) if after.matches(&plan) => CheckResult::warn(
                        ID,
                        TITLE,
                        format!(
                            "the SCM held a weaker recovery configuration ({difference}); \
                                 this run re-applied the ladder ({})",
                            after.ladder_text()
                        ),
                    )
                    .with_fix(format!(
                        "re-applied {} (was {difference})",
                        plan.ladder_text()
                    )),
                    RecoveryQuery::Configured(after) => CheckResult::warn(
                        ID,
                        TITLE,
                        format!(
                            "the ladder was re-applied but the SCM still reads differently: {}",
                            after.difference(&plan)
                        ),
                    )
                    .with_remediation(format!(
                        "`{command}` run by hand shows the difference; a group policy may be \
                         overriding it"
                    )),
                    other => CheckResult::warn(
                        ID,
                        TITLE,
                        format!(
                            "the ladder was re-applied but the SCM could not be read back \
                             afterwards ({other:?})"
                        ),
                    ),
                },
                Err(reason) => CheckResult::warn(
                    ID,
                    TITLE,
                    format!(
                        "the SCM holds a weaker recovery configuration ({difference}) and the \
                         re-apply failed: {reason}"
                    ),
                )
                .with_remediation(format!("run `{command}` by hand as Administrator")),
            }
        }
    }
}

/// Runs the doctor, prints (or writes) the report and returns the process exit code.
///
/// `--out <PATH>` writes the same bytes stdout would carry to a file instead, atomically
/// (temp in the same folder, then rename) so a reader can never see half a document.
/// That path exists for one caller: the tray's elevated repair, which is launched with
/// `ShellExecuteExW` and therefore has no pipe to its parent (hardening wave 13).
pub fn run(options: &CliOptions) -> u8 {
    let env = DoctorEnv::from_cli(options);
    let report = check_all(&env);

    let text = if options.json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => text,
            Err(err) => {
                eprintln!("[doctor] cannot serialise the report: {err}");
                return crate::recover_cli::EXIT_USAGE;
            }
        }
    } else {
        human_report(&report)
    };

    match options.out.as_deref() {
        Some(path) => {
            if let Err(err) = write_report(path, &text) {
                eprintln!("[doctor] cannot write {}: {err}", path.display());
                return crate::recover_cli::EXIT_USAGE;
            }
        }
        None => println!("{text}"),
    }

    if report.has_failures() {
        EXIT_DOCTOR_FAIL
    } else {
        0
    }
}

/// Writes the report atomically: `<name>.tmp-<pid>` then rename over the target.
///
/// The rename is the moment the file becomes the report; a tray that reads the path at any
/// other time either sees the previous file or the complete new one. The temporary file is
/// removed on failure so a repaired run never leaves a `.tmp-…` behind in the user's folder.
///
/// Shared with `--allowlist-remove --out` (hardening wave 14): one atomic-report helper, one
/// contract for every command an elevated child has to answer through a file.
pub(crate) fn write_report(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temporary = path.with_file_name(format!(
        "{}.tmp-{}",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "doctor.json".to_string()),
        std::process::id()
    ));
    if let Err(err) = std::fs::write(&temporary, text.as_bytes()) {
        let _ = std::fs::remove_file(&temporary);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(err);
    }
    Ok(())
}

/// The human report as a string (the same text `print_human` used to print).
fn human_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "BlackWall doctor — schema {} platform={} elevated={}\n",
        report.schema_version, report.platform, report.elevated
    ));
    for check in &report.checks {
        out.push_str(&format!(
            "{:<4}  {:<15} {}\n",
            check.status.name(),
            check.id,
            check.detail
        ));
        if let Some(hint) = &check.remediation {
            out.push_str(&format!("      hint: {hint}\n"));
        }
        if let Some(action) = &check.action {
            out.push_str(&format!("      did:  {action}\n"));
        }
    }
    if report.fixed > 0 {
        out.push_str(&format!(
            "auto-fixed: {} check(s) were repaired by this run\n",
            report.fixed
        ));
    }
    out.push_str(&format!(
        "summary: {} pass, {} warn, {} fail, {} auto-fixed — overall {}\n",
        report.passed,
        report.warned,
        report.failed,
        report.fixed,
        report.overall.name()
    ));
    if let Some(reason) = report
        .checks
        .iter()
        .find(|check| check.status == CheckStatus::Fail)
        .map(|check| check.id)
    {
        out.push_str(&format!("first failure: {reason}\n"));
    }
    out
}

#[allow(dead_code)]
fn print_human(report: &DoctorReport) {
    print!("{}", human_report(report));
}

/// Convenience used by `--doctor` tests and by the installer: the number of failing checks.
pub fn failure_count(report: &DoctorReport) -> usize {
    report.failed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary_deploy;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_doctor_{}_{}_{}",
            std::process::id(),
            name,
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// A healthy environment on a synthetic filesystem (Linux and Windows).
    fn healthy_env(name: &str) -> DoctorEnv {
        let dir = temp_dir(name);
        let data = dir.join("data");
        let watch = data.join("Protected");
        std::fs::create_dir_all(&watch).expect("watch dir");
        canary_deploy::deploy_canaries(&watch);
        let fonts = dir.join("fonts");
        std::fs::create_dir_all(&fonts).expect("fonts");
        std::fs::write(fonts.join("malgun.ttf"), b"font").expect("font stub");

        DoctorEnv {
            platform: "unix".to_string(),
            elevated: false,
            service_state: ServiceState::NotEvaluated,
            data_dir: data.clone(),
            intel_db: data.join("intel").join(blackwall_intel::DB_FILE_NAME),
            rules_root: data.join("intel").join(blackwall_intel::RULES_SUBDIR),
            allowlist_file: data.join("allowlist.json"),
            decoy_registry: data.join("watchdogs").join("registry.json"),
            fonts_dir: fonts,
            driver_dir: dir.join("driver"),
            watch_dirs: vec![watch],
            quarantine_root: data.join("Quarantine"),
            crash_state: blackwall_core::crash::path_in(&data),
            log_file: None,
            repair: true,
            test_exfil_loopback_port: None,
        }
    }

    fn find<'a>(report: &'a DoctorReport, id: &str) -> &'a CheckResult {
        report
            .checks
            .iter()
            .find(|check| check.id == id)
            .unwrap_or_else(|| panic!("no check {id}"))
    }

    // ------------------------------------------------------------------------------------
    // Hardening wave 19: who edited the allowlist
    // ------------------------------------------------------------------------------------

    #[test]
    fn an_external_allowlist_edit_is_a_warning_not_a_failure() {
        let env = healthy_env("allowlist-tamper");
        let now = now_ms();
        crate::allowlist::record_tamper_events(
            &env.allowlist_file,
            &[crate::allowlist::TamperEvent {
                kind: crate::allowlist::TamperKind::Added,
                image_path: r"C:\Users\me\AppData\Local\Temp\helper.exe".to_string(),
                recorded_sha256: None,
                found_sha256: None,
                reverted: false,
                at_ms: now,
            }],
        )
        .expect("record");

        let report = check_all(&env);
        let check = find(&report, "allowlist-integrity");
        assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
        assert!(check.detail.contains("1 addition"), "{}", check.detail);
        assert!(
            check.detail.contains("without a digest"),
            "the dangerous shape is named: {}",
            check.detail
        );
        assert!(check.remediation.is_some());
        assert!(
            !report.has_failures(),
            "protection is working; this is something to review"
        );
    }

    #[test]
    fn an_old_external_edit_stops_being_a_warning_but_stays_on_the_record() {
        let env = healthy_env("allowlist-old-tamper");
        let old = now_ms()
            .saturating_sub(crate::allowlist::TAMPER_WARN_WINDOW_MS)
            .saturating_sub(60_000);
        crate::allowlist::record_tamper_events(
            &env.allowlist_file,
            &[crate::allowlist::TamperEvent {
                kind: crate::allowlist::TamperKind::Modified,
                image_path: r"C:\Apps\agent.exe".to_string(),
                recorded_sha256: Some("a".repeat(64)),
                found_sha256: Some("b".repeat(64)),
                reverted: true,
                at_ms: old,
            }],
        )
        .expect("record");

        let report = check_all(&env);
        let check = find(&report, "allowlist-integrity");
        assert_eq!(check.status, CheckStatus::Pass, "{check:?}");
        assert!(check.detail.contains("older than the warning window"));
        assert_eq!(
            crate::allowlist::load_tamper_ledger(&env.allowlist_file)
                .0
                .events
                .len(),
            1,
            "the record itself is not dropped"
        );
    }

    #[test]
    fn a_damaged_tamper_record_is_a_warning_not_a_silent_pass() {
        let env = healthy_env("allowlist-tamper-damaged");
        std::fs::write(
            crate::allowlist::tamper_path(&env.allowlist_file),
            b"{ not json",
        )
        .expect("damage");
        let report = check_all(&env);
        let check = find(&report, "allowlist-integrity");
        assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
        assert!(
            check.detail.contains("could not be read"),
            "{}",
            check.detail
        );
    }

    #[test]
    fn a_healthy_linux_host_reports_only_warnings() {
        let env = healthy_env("healthy");
        let report = check_all(&env);

        assert_eq!(report.schema_version, DOCTOR_SCHEMA_VERSION);
        assert_eq!(report.checks.len(), 17);
        assert!(!report.has_failures(), "{:?}", report.checks);
        assert_eq!(find(&report, "font").status, CheckStatus::Pass);
        assert_eq!(find(&report, "data-dir").status, CheckStatus::Pass);
        assert_eq!(find(&report, "kernel-port").status, CheckStatus::Warn);
        assert_eq!(find(&report, "etw").status, CheckStatus::Warn);
        assert_eq!(
            find(&report, "intel-db").status,
            CheckStatus::Warn,
            "missing db"
        );
        assert_eq!(find(&report, "driver-staging").status, CheckStatus::Warn);
        assert_eq!(find(&report, "isolation-state").status, CheckStatus::Pass);
        assert_eq!(find(&report, "retention").status, CheckStatus::Pass);
        assert_eq!(find(&report, "startup-lock").status, CheckStatus::Pass);
        assert_eq!(
            find(&report, "intel-rules").status,
            CheckStatus::Pass,
            "a fresh install has no bundle, which is the shipped state"
        );
        // Wave 7: the twelfth check. It never claims a configuration nobody holds — on Linux
        // it says `windows_only`, and on a Windows host without the service `not_installed`.
        // Both are the same warning with a different reason, so the test accepts either: this
        // synthetic environment has no SCM on one platform and no BlackWall service on the
        // other (KH-050's lesson, caught by the Windows runner).
        assert_eq!(find(&report, "service-recovery").status, CheckStatus::Warn);
        // Phase 4: the seventeenth check (Read-Canary). Off Windows it is a warning, never a
        // failure, and the test-loopback hook is reported when set.
        assert_eq!(find(&report, "read-canary").status, CheckStatus::Warn);
        let recovery_detail = &find(&report, "service-recovery").detail;
        assert!(
            recovery_detail.contains("windows_only") || recovery_detail.contains("not_installed"),
            "{recovery_detail}"
        );
        assert_eq!(report.overall, CheckStatus::Warn);
        assert_eq!(failure_count(&report), 0);

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_missing_font_falls_back_with_a_hint() {
        let env = healthy_env("font");
        std::fs::remove_file(env.fonts_dir.join("malgun.ttf")).expect("remove");
        let report = check_all(&env);
        let font = find(&report, "font");
        assert_eq!(font.status, CheckStatus::Warn);
        assert!(font.detail.contains("boxes"));
        assert!(font
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("malgun.ttf"));

        std::fs::write(env.fonts_dir.join("gulim.ttc"), b"font").expect("stub");
        let report = check_all(&env);
        let with_alternative = find(&report, "font");
        assert_eq!(with_alternative.status, CheckStatus::Warn);
        assert!(with_alternative.detail.contains("gulim.ttc"));

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_corrupt_intel_database_is_quarantined_and_rebuilt() {
        let env = healthy_env("intel-corrupt");
        std::fs::create_dir_all(env.intel_db.parent().expect("parent")).expect("intel dir");
        std::fs::write(&env.intel_db, b"this is definitely not sqlite").expect("write");

        let report = check_all(&env);
        let check = find(&report, "intel-db");
        assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
        let action = check.action.as_deref().unwrap_or_default();
        assert!(action.contains(".corrupt-"), "{action}");
        // A repair is a fact about the run, counted in the summary — not a wording rule.
        assert!(check.fixed, "{check:?}");
        assert_eq!(report.fixed, 1, "one check was repaired: {report:?}");
        let json = serde_json::to_value(&report).expect("json");
        assert_eq!(json["fixed"], 1, "the summary carries the count");
        assert_eq!(json["checks"][2]["fixed"], true, "and so does the check");

        // The old bytes are preserved under the backup name, and a database exists again.
        let parent = env.intel_db.parent().expect("parent").to_path_buf();
        let backups: Vec<String> = std::fs::read_dir(&parent)
            .expect("read_dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.contains(".corrupt-"))
            .collect();
        assert_eq!(backups.len(), 1, "{backups:?}");
        assert!(matches!(
            blackwall_intel::db::quick_check(&env.intel_db),
            blackwall_intel::db::DbHealth::Ok
        ));

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_corrupt_database_without_repair_is_a_failure() {
        let mut env = healthy_env("intel-norepair");
        std::fs::create_dir_all(env.intel_db.parent().expect("parent")).expect("intel dir");
        std::fs::write(&env.intel_db, b"garbage").expect("write");
        env.repair = false;

        let report = check_all(&env);
        let check = find(&report, "intel-db");
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("--no-repair"));
        assert!(std::fs::read(&env.intel_db).expect("read") == b"garbage");

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_running_service_in_degraded_intel_mode_is_reported_even_when_the_file_is_sound() {
        // Hardening wave 15: the file can be perfectly healthy *now* and the running service still
        // be protecting without it (it started while the file was broken, or a lookup failed).
        // A PASS there would be a lie about protection.
        let env = healthy_env("intel-degraded");
        let intel_dir = env.intel_db.parent().expect("parent").to_path_buf();
        std::fs::create_dir_all(&intel_dir).expect("intel dir");
        let fresh = blackwall_intel::db::ThreatDb::open(&env.intel_db).expect("healthy db");
        drop(fresh);

        // Without a marker the sound file is a PASS.
        let before = check_all(&env);
        assert_eq!(find(&before, "intel-db").status, CheckStatus::Pass);

        let degraded = crate::intel::Degraded {
            reason: crate::intel::DegradeReason::Corrupt,
            detail: "sqlite: file is not a database".to_string(),
            since_ms: 1_700_000_000_000,
            source: "open".to_string(),
        };
        std::fs::write(
            crate::intel::degraded_marker_path(&intel_dir),
            degraded.to_json(),
        )
        .expect("marker");

        let report = check_all(&env);
        let check = find(&report, "intel-db");
        assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
        assert!(
            check.detail.contains("degraded intel mode"),
            "{}",
            check.detail
        );
        assert!(check.detail.contains("reason=corrupt"), "{}", check.detail);
        assert!(
            check
                .remediation
                .as_deref()
                .unwrap_or("")
                .contains("--doctor --fix"),
            "the user is told how to leave the state: {check:?}"
        );
        assert!(
            !check.fixed,
            "nothing was repaired: the service has to restart"
        );

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn an_unreadable_degraded_marker_is_a_warning_not_a_silent_pass() {
        // Hardening wave 22 changed this answer on purpose. Wave 15's rule was "a marker nobody
        // can read is not evidence of a state", and that is still true — but the check must not
        // answer *Pass* either: the same file, in the shape the doctor cannot read, is what a
        // service writes when it degrades, so silence here is a green light over an unknown
        // (KH-139, KH-147). WARN and a sentence: the database is sound, the marker is not.
        let env = healthy_env("intel-marker-garbage");
        let intel_dir = env.intel_db.parent().expect("parent").to_path_buf();
        std::fs::create_dir_all(&intel_dir).expect("intel dir");
        let fresh = blackwall_intel::db::ThreatDb::open(&env.intel_db).expect("healthy db");
        drop(fresh);
        std::fs::write(
            crate::intel::degraded_marker_path(&intel_dir),
            b"{ not json",
        )
        .expect("marker");

        let report = check_all(&env);
        let check = find(&report, "intel-db");
        assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
        assert!(
            check.detail.contains("cannot be read"),
            "the unreadable marker is named: {}",
            check.detail
        );
        assert!(
            check.detail.contains("intel_degraded.json"),
            "and so is the file: {}",
            check.detail
        );
        assert!(
            !check.detail.contains("degraded intel mode (reason"),
            "it never invents a degradation the marker does not name: {}",
            check.detail
        );
        assert!(
            !check.fixed,
            "nothing is repaired without the service restarting"
        );
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn corrupt_configuration_files_are_replaced_and_reported() {
        let env = healthy_env("config");
        std::fs::create_dir_all(env.allowlist_file.parent().expect("parent")).expect("data");
        std::fs::write(&env.allowlist_file, b"{ not json").expect("write");
        std::fs::create_dir_all(env.decoy_registry.parent().expect("parent")).expect("watchdogs");
        std::fs::write(&env.decoy_registry, b"[1,2,3]").expect("write");

        let report = check_all(&env);
        let check = find(&report, "config-json");
        assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
        assert!(check.detail.contains("allowlist.json"));
        assert!(check.detail.contains("registry.json"));
        let action = check.action.as_deref().unwrap_or_default();
        assert!(action.contains("re-initialised the allowlist"), "{action}");

        let allowlist: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&env.allowlist_file).expect("read"))
                .expect("valid json");
        assert_eq!(allowlist["entries"].as_array().map(Vec::len), Some(0));
        assert!(blackwall_core::decoy::read_registry(&env.decoy_registry).is_ok());

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn valid_configuration_files_pass() {
        let env = healthy_env("config-ok");
        std::fs::create_dir_all(env.allowlist_file.parent().expect("parent")).expect("data");
        std::fs::write(&env.allowlist_file, br#"{"version":1,"entries":[]}"#).expect("write");
        std::fs::create_dir_all(env.decoy_registry.parent().expect("parent")).expect("watchdogs");
        blackwall_core::decoy::write_registry(&env.decoy_registry, &[], now_ms())
            .expect("registry");

        let report = check_all(&env);
        let check = find(&report, "config-json");
        assert_eq!(check.status, CheckStatus::Pass);
        assert!(check.detail.contains("2 configuration file(s)"));

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_modified_decoy_is_reported_as_evidence() {
        let env = healthy_env("decoy");
        let decoy = env.watch_dirs[0].join("!00_bw_canary_01.docx");
        std::fs::write(&decoy, b"PK\x03\x04payload written by something").expect("write");

        let report = check_all(&env);
        let check = find(&report, "data-dir");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check.detail.contains("differ from the pristine content"),
            "{}",
            check.detail
        );
        assert!(check.detail.contains("!00_bw_canary_01.docx"));

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_missing_decoy_is_reported_but_not_a_failure() {
        let env = healthy_env("decoy-missing");
        std::fs::remove_file(env.watch_dirs[0].join("zzz_bw_canary_03.pdf")).expect("remove");
        let report = check_all(&env);
        let check = find(&report, "data-dir");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("missing"));
        assert!(!report.has_failures());

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_crash_loop_fails_a_single_death_only_warns_and_no_history_passes() {
        use blackwall_core::crash::CrashLedger;

        let env = healthy_env("crash-loop");
        // Nothing written yet: the service has not run under this data folder.
        let report = check_all(&env);
        assert_eq!(find(&report, "crash-loop").status, CheckStatus::Pass);
        assert!(find(&report, "crash-loop")
            .detail
            .contains("no crash history"));

        let now = now_ms();
        let path = env.crash_state.clone();

        // One death, then a clean run: a power cut, not a defect.
        let (mut ledger, _) = CrashLedger::load(&path);
        ledger.begin_start(now.saturating_sub(120_000));
        ledger.save().expect("save");
        let (mut ledger, _) = CrashLedger::load(&path);
        ledger.begin_start(now.saturating_sub(90_000));
        ledger.mark_clean(now.saturating_sub(80_000));
        ledger.save().expect("save");
        let report = check_all(&env);
        let check = find(&report, "crash-loop");
        assert_eq!(check.status, CheckStatus::Warn, "{}", check.detail);
        assert!(check.detail.contains("died 1 time"), "{}", check.detail);
        assert!(
            check.remediation.is_some(),
            "a warning still says what to do"
        );

        // Three restarts of a service that never lives: two unclean exits inside ten minutes
        // with nothing clean in between is a loop, and a loop is a FAIL (KH-090).
        for offset in [3_000u64, 2_000, 1_000] {
            let (mut ledger, _) = CrashLedger::load(&path);
            ledger.begin_start(now.saturating_sub(offset));
            ledger.save().expect("save");
        }
        let report = check_all(&env);
        let check = find(&report, "crash-loop");
        assert_eq!(check.status, CheckStatus::Fail, "{}", check.detail);
        assert!(check.detail.contains("unclean exits inside 10 minutes"));
        let hint = check.remediation.as_deref().unwrap_or_default();
        assert!(hint.contains("--support-bundle"), "{hint}");
        assert_eq!(report.overall, CheckStatus::Fail);

        // A clean shutdown after the loop retires the alarm: the service proved it can run.
        let (mut ledger, _) = CrashLedger::load(&path);
        ledger.mark_clean(now);
        ledger.save().expect("save");
        let report = check_all(&env);
        assert_ne!(find(&report, "crash-loop").status, CheckStatus::Fail);

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_damaged_crash_ledger_is_a_warning_that_names_the_problem() {
        let env = healthy_env("crash-corrupt");
        std::fs::create_dir_all(env.crash_state.parent().expect("data")).expect("data");
        std::fs::write(&env.crash_state, b"{ not a document").expect("write");
        let report = check_all(&env);
        let check = find(&report, "crash-loop");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check.detail.contains("could not be parsed"),
            "{}",
            check.detail
        );
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    fn write_health_fixture(env: &DoctorEnv, health: &blackwall_core::decoy::DecoyHealthFile) {
        let path = env
            .decoy_registry
            .with_file_name(crate::watchdog::HEALTH_FILE);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("watchdogs");
        blackwall_core::decoy::write_health(&path, health).expect("health");
    }

    fn health_fixture(
        suspended: bool,
        last: Option<blackwall_core::decoy::DecoyExitRecord>,
    ) -> blackwall_core::decoy::DecoyHealthFile {
        blackwall_core::decoy::DecoyHealthFile {
            version: blackwall_core::decoy::DECOY_SCHEMA_VERSION,
            updated_at_ms: now_ms(),
            target: 1,
            decoys: Vec::new(),
            consecutive_failures: if suspended { 5 } else { 1 },
            suspended,
            next_restart_at_ms: Some(now_ms() + 8_000),
            restarts: 4,
            kills: 0,
            ends: if suspended { 5 } else { 1 },
            last_exit: last,
        }
    }

    #[test]
    fn a_decoy_that_cannot_start_is_named_in_the_data_dir_check() {
        // Issue #7: the VM's decoy copy could not find its runtime DLL. The doctor must say
        // so instead of leaving a bare "1/1 decoys intact" line that hides a dead watchdog.
        let env = healthy_env("decoy-health-start-failed");
        write_health_fixture(
            &env,
            &health_fixture(
                false,
                Some(blackwall_core::decoy::DecoyExitRecord {
                    decoy_id: 1,
                    decoy_pid: 6372,
                    exit_code: Some(crate::watchdog::STATUS_DLL_NOT_FOUND),
                    uptime_ms: 12,
                    kind: "start_failed".to_string(),
                    detail:
                        "could not start: STATUS_DLL_NOT_FOUND (exit code 0xC0000135 after 12 ms)"
                            .to_string(),
                    at_ms: now_ms(),
                    suspected_pid: None,
                }),
            ),
        );
        let report = check_all(&env);
        let check = find(&report, "data-dir");
        assert_eq!(check.status, CheckStatus::Warn, "{}", check.detail);
        assert!(
            check.detail.contains("decoy watchdog: 0/1 alive"),
            "{}",
            check.detail
        );
        assert!(
            check.detail.contains("STATUS_DLL_NOT_FOUND"),
            "{}",
            check.detail
        );
        assert!(
            check.detail.contains("next replacement in"),
            "{}",
            check.detail
        );
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_suspended_watchdog_is_a_warning_with_the_reason_and_the_retry() {
        let env = healthy_env("decoy-health-suspended");
        write_health_fixture(
            &env,
            &health_fixture(
                true,
                Some(blackwall_core::decoy::DecoyExitRecord {
                    decoy_id: 1,
                    decoy_pid: 6400,
                    exit_code: Some(0),
                    uptime_ms: 20,
                    kind: "start_failed".to_string(),
                    detail: "could not start: exited inside the start-up window (exit code 0x00000000 after 20 ms)"
                        .to_string(),
                    at_ms: now_ms(),
                    suspected_pid: None,
                }),
            ),
        );
        let report = check_all(&env);
        let check = find(&report, "data-dir");
        assert_eq!(check.status, CheckStatus::Warn, "{}", check.detail);
        assert!(
            check.detail.contains("suspended after 5"),
            "{}",
            check.detail
        );
        assert!(
            check.detail.contains("not a kill attempt"),
            "{}",
            check.detail
        );
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_watchdog_watching_a_live_decoy_stays_a_pass() {
        let env = healthy_env("decoy-health-live");
        let mut health = health_fixture(false, None);
        health.decoys = vec![blackwall_core::decoy::DecoyRecord {
            id: 1,
            pid: 4321,
            image: "watchdogs/blackwall-wd-1.exe".to_string(),
        }];
        health.restarts = 1;
        health.ends = 0;
        write_health_fixture(&env, &health);
        let report = check_all(&env);
        let check = find(&report, "data-dir");
        assert_eq!(check.status, CheckStatus::Pass, "{}", check.detail);
        assert!(
            check.detail.contains("decoy watchdog: 1/1 alive"),
            "{}",
            check.detail
        );
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn an_unreadable_watchdog_health_file_is_a_warning_not_a_crash() {
        let env = healthy_env("decoy-health-broken");
        let path = env
            .decoy_registry
            .with_file_name(crate::watchdog::HEALTH_FILE);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("watchdogs");
        std::fs::write(&path, b"{ not a document").expect("write");
        let report = check_all(&env);
        let check = find(&report, "data-dir");
        assert_eq!(check.status, CheckStatus::Warn, "{}", check.detail);
        assert!(
            check.detail.contains("could not be read"),
            "{}",
            check.detail
        );
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn an_unwritable_data_directory_fails() {
        let dir = temp_dir("unwritable");
        let blocker = dir.join("blocked");
        // A *file* where the directory should be: `create_dir_all` cannot succeed.
        std::fs::write(&blocker, b"file").expect("write");
        let env = DoctorEnv {
            platform: "unix".to_string(),
            elevated: false,
            service_state: ServiceState::NotEvaluated,
            data_dir: blocker.clone(),
            intel_db: blocker.join("intel").join(blackwall_intel::DB_FILE_NAME),
            rules_root: blocker.join("intel").join(blackwall_intel::RULES_SUBDIR),
            allowlist_file: blocker.join("allowlist.json"),
            decoy_registry: blocker.join("registry.json"),
            fonts_dir: blocker.clone(),
            driver_dir: blocker.clone(),
            watch_dirs: vec![blocker.clone()],
            quarantine_root: blocker.clone(),
            crash_state: blackwall_core::crash::path_in(&blocker),
            log_file: None,
            repair: true,
            test_exfil_loopback_port: None,
        };
        let report = check_all(&env);
        assert_eq!(find(&report, "data-dir").status, CheckStatus::Fail);
        assert!(report.has_failures());
        assert_eq!(report.overall, CheckStatus::Fail);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_unstaged_driver_warns_and_an_unsigned_one_fails() {
        let env = healthy_env("driver");
        let report = check_all(&env);
        let missing = find(&report, "driver-staging");
        assert_eq!(missing.status, CheckStatus::Warn);
        assert!(missing.detail.contains("built without -DriverDir"));

        std::fs::create_dir_all(&env.driver_dir).expect("driver dir");
        std::fs::write(env.driver_dir.join("blackwall_flt.sys"), b"MZ not really").expect("write");
        let report = check_all(&env);
        let present = find(&report, "driver-staging");
        // Off Windows the signature cannot be read, so this is a WARN; on Windows an
        // unsigned staged driver is a FAIL.
        if cfg!(windows) {
            assert_eq!(present.status, CheckStatus::Fail);
        } else {
            assert_eq!(present.status, CheckStatus::Warn);
            assert!(present.detail.contains("cannot be verified"));
        }

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn reachable_ports_and_elevation_change_the_verdict() {
        let mut env = healthy_env("windows");
        env.platform = "windows".to_string();
        env.elevated = true;
        let report = check_all(&env);
        // ETW passes with an elevated token; the kernel port is probed for real, which on a
        // host without the driver is still a WARN (never a load failure).
        assert_eq!(find(&report, "etw").status, CheckStatus::Pass);
        let port = find(&report, "kernel-port");
        assert!(
            matches!(port.status, CheckStatus::Pass | CheckStatus::Warn),
            "{port:?}"
        );

        // A standard-user doctor with no service state and no service log cannot open ETW
        // itself and has nothing else to go on: that is a WARN, not a FAIL about its token.
        env.elevated = false;
        let report = check_all(&env);
        let not_elevated = find(&report, "etw");
        assert_eq!(not_elevated.status, CheckStatus::Warn, "{not_elevated:?}");
        assert!(
            not_elevated.detail.contains("non-elevated"),
            "{not_elevated:?}"
        );
        assert!(not_elevated
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("RunAs"));

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    /// A synthetic service log in the exact shape the logger writes.
    fn write_service_log(path: &Path, lines: &[&str]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("log dir");
        }
        std::fs::write(path, format!("{}\n", lines.join("\n"))).expect("log");
    }

    fn set_log_age(path: &Path, age: std::time::Duration) {
        let file = std::fs::File::options()
            .write(true)
            .open(path)
            .expect("open log");
        file.set_times(std::fs::FileTimes::new().set_modified(std::time::SystemTime::now() - age))
            .expect("set mtime");
    }

    fn standard_user_windows_env(name: &str, state: ServiceState) -> DoctorEnv {
        let mut env = healthy_env(name);
        env.platform = "windows".to_string();
        env.elevated = false;
        env.service_state = state;
        env
    }

    #[test]
    fn scm_states_map_to_the_service_state_table() {
        assert_eq!(service_state_from_scm(4), ServiceState::Running);
        assert_eq!(
            service_state_from_scm(1),
            ServiceState::NotRunning {
                label: "stopped".to_string()
            }
        );
        assert!(matches!(
            service_state_from_scm(2),
            ServiceState::NotRunning { .. }
        ));
        assert!(matches!(
            service_state_from_scm(99),
            ServiceState::Unknown { .. }
        ));
    }

    #[test]
    fn a_standard_user_doctor_credits_the_running_services_etw_session() {
        let mut env = standard_user_windows_env("etw-service-ok", ServiceState::Running);
        let log = env.data_dir.join("logs").join("blackwall-svc.log");
        write_service_log(
            &log,
            &[
                r#"[svc] t=0.100s level=info msg="etw_started" session=BlackWall-Watch providers="Microsoft-Windows-Kernel-Process, Microsoft-Windows-Kernel-File" file_keywords=0x10"#,
                r#"[svc] t=0.400s level=info msg="ready" watch_dirs=1"#,
                r#"[svc] t=10.000s level=info msg="etw_stats" pushed=1351824 dropped=0 attributed=75717 canary_writes=0 tracked_objects=2418"#,
            ],
        );
        env.log_file = Some(log);

        let check = check_etw(&env);
        assert_eq!(check.status, CheckStatus::Pass, "{check:?}");
        assert!(check.detail.contains("etw_started"), "{}", check.detail);
        assert!(check.detail.contains("pushed=1351824"), "{}", check.detail);
        assert!(check.detail.contains("not elevated"), "{}", check.detail);
        assert!(
            check.detail.contains("service is running"),
            "{}",
            check.detail
        );
        assert!(check.remediation.is_none(), "{check:?}");

        let report = check_all(&env);
        assert_eq!(find(&report, "etw").status, CheckStatus::Pass);
        assert_eq!(find(&report, "etw").detail, check.detail);

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_running_service_whose_log_says_etw_unavailable_fails() {
        let mut env = standard_user_windows_env("etw-down", ServiceState::Running);
        let log = env.data_dir.join("logs").join("blackwall-svc.log");
        write_service_log(
            &log,
            &[
                r#"[svc] t=0.100s level=info msg="etw_started" session=BlackWall-Watch"#,
                r#"[svc] t=12.000s level=warn msg="etw_unavailable" detail="EtwNativeError(AccessDenied)""#,
                r#"[svc] t=20.000s level=info msg="etw_stats" pushed=0 dropped=0 attributed=0 canary_writes=0 tracked_objects=0"#,
            ],
        );
        env.log_file = Some(log);

        let check = check_etw(&env);
        assert_eq!(check.status, CheckStatus::Fail, "{check:?}");
        assert!(check.detail.contains("etw_unavailable"), "{}", check.detail);
        assert!(check.detail.contains("AccessDenied"), "{}", check.detail);
        assert!(check.remediation.is_some(), "{check:?}");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn the_newest_etw_line_wins_and_a_restart_recovers() {
        let text = concat!(
            "[svc] t=1.0s level=info msg=\"etw_started\"\n",
            "[svc] t=5.0s level=warn msg=\"etw_unavailable\" detail=\"EtwNativeError(AlreadyExist)\"\n",
            "[svc] t=130.0s level=warn msg=\"etw_restarted\" reason=\"no_records_or_not_running\"\n",
            "[svc] t=140.0s level=info msg=\"etw_stats\" pushed=12 dropped=0 attributed=3 canary_writes=0 tracked_objects=4\n",
        );
        match scan_etw_log(text) {
            Some(EtwLogFinding::Running { event, stats }) => {
                assert_eq!(event, "etw_restarted");
                assert_eq!(
                    stats.as_deref(),
                    Some("pushed=12 attributed=3 tracked_objects=4")
                );
            }
            other => panic!("expected a running session: {other:?}"),
        }
        let ended = concat!(
            "[svc] t=0.1s level=info msg=\"etw_started\"\n",
            "[svc] t=9.0s level=info msg=\"shutdown\" reason=stop_requested\n",
        );
        assert_eq!(scan_etw_log(ended), Some(EtwLogFinding::Stopped));
        assert_eq!(scan_etw_log("not a service log\n"), None);
    }

    #[test]
    fn a_stopped_service_is_a_warning_for_a_standard_user_doctor() {
        let mut env = standard_user_windows_env(
            "etw-stopped",
            ServiceState::NotRunning {
                label: "stopped".to_string(),
            },
        );
        let log = env.data_dir.join("logs").join("blackwall-svc.log");
        write_service_log(
            &log,
            &[
                r#"[svc] t=0.100s level=info msg="etw_started" session=BlackWall-Watch"#,
                r#"[svc] t=9.000s level=info msg="shutdown" reason=stop_requested"#,
            ],
        );
        env.log_file = Some(log);

        let check = check_etw(&env);
        assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
        assert!(check.detail.contains("stopped"), "{}", check.detail);
        assert!(check.detail.contains("shutdown"), "{}", check.detail);
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_stale_or_missing_log_never_passes_and_never_fails_by_itself() {
        let mut env = standard_user_windows_env("etw-stale", ServiceState::Running);
        let log = env.data_dir.join("logs").join("blackwall-svc.log");
        write_service_log(
            &log,
            &[
                r#"[svc] t=0.100s level=info msg="etw_started" session=BlackWall-Watch"#,
                r#"[svc] t=10.000s level=info msg="etw_stats" pushed=1 dropped=0 attributed=0 canary_writes=0 tracked_objects=1"#,
            ],
        );
        set_log_age(&log, std::time::Duration::from_secs(600));
        env.log_file = Some(log);

        let stale = check_etw(&env);
        assert_eq!(stale.status, CheckStatus::Warn, "{stale:?}");
        assert!(stale.detail.contains("older than"), "{}", stale.detail);
        assert!(stale.remediation.is_some(), "{stale:?}");

        env.log_file = None;
        let missing = check_etw(&env);
        assert_eq!(missing.status, CheckStatus::Warn, "{missing:?}");
        assert!(
            missing.detail.contains("no service log"),
            "{}",
            missing.detail
        );
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_service_running_with_etw_disabled_is_a_warning_with_the_flag_named() {
        let mut env = standard_user_windows_env("etw-disabled", ServiceState::Running);
        let log = env.data_dir.join("logs").join("blackwall-svc.log");
        write_service_log(
            &log,
            &[
                r#"[svc] t=0.100s level=info msg="etw_disabled" reason=--no-etw"#,
                r#"[svc] t=10.000s level=info msg="etw_stats" pushed=0 dropped=0 attributed=0 canary_writes=0 tracked_objects=0"#,
            ],
        );
        env.log_file = Some(log);

        let check = check_etw(&env);
        assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
        assert!(check.detail.contains("etw_disabled"), "{}", check.detail);
        assert!(check
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("--no-etw"));
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_session_started_before_rotation_is_still_found_in_the_rotated_log() {
        let mut env = standard_user_windows_env("etw-rotated", ServiceState::Running);
        let log = env.data_dir.join("logs").join("blackwall-svc.log");
        let rotated = blackwall_core::retention::slot_path(&log, 1);
        write_service_log(
            &rotated,
            &[
                r#"[svc] t=0.100s level=info msg="etw_started" session=BlackWall-Watch"#,
                r#"[svc] t=10.000s level=info msg="etw_stats" pushed=2 dropped=0 attributed=0 canary_writes=0 tracked_objects=1"#,
            ],
        );
        write_service_log(
            &log,
            &[
                r#"[svc] t=20.000s level=info msg="etw_stats" pushed=3 dropped=0 attributed=1 canary_writes=0 tracked_objects=2"#,
            ],
        );
        env.log_file = Some(log);

        let check = check_etw(&env);
        assert_eq!(check.status, CheckStatus::Pass, "{check:?}");
        assert!(check.detail.contains("etw_started"), "{}", check.detail);
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_standard_user_write_probe_denial_is_classified_as_skipped_only_on_windows() {
        let mut env = healthy_env("data-probe-class");
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        env.platform = "unix".to_string();
        env.elevated = false;
        assert!(matches!(
            classify_data_dir_write_error(&env, &denied),
            DataDirWrite::Unavailable { .. }
        ));
        env.platform = "windows".to_string();
        assert!(matches!(
            classify_data_dir_write_error(&env, &denied),
            DataDirWrite::SkippedNotElevated { .. }
        ));
        env.elevated = true;
        assert!(matches!(
            classify_data_dir_write_error(&env, &denied),
            DataDirWrite::Unavailable { .. }
        ));
        env.elevated = false;
        let other = std::io::Error::from(std::io::ErrorKind::StorageFull);
        assert!(matches!(
            classify_data_dir_write_error(&env, &other),
            DataDirWrite::Unavailable { .. }
        ));
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_locked_data_folder_with_a_running_service_is_a_pass_for_a_standard_user() {
        let env = standard_user_windows_env("data-skip-running", ServiceState::Running);
        let check = check_data_dir_with(
            &env,
            DataDirWrite::SkippedNotElevated {
                error: "액세스가 거부되었습니다. (os error 5)".to_string(),
            },
        );
        assert_eq!(check.status, CheckStatus::Pass, "{check:?}");
        assert!(check.detail.contains("non-elevated"), "{}", check.detail);
        assert!(
            check.detail.contains("write probe was skipped"),
            "{}",
            check.detail
        );
        assert!(
            check.detail.contains("service is running"),
            "{}",
            check.detail
        );
        assert!(
            check.detail.contains("decoys intact in 1 watch folder(s)"),
            "{}",
            check.detail
        );
        assert!(check.remediation.is_none(), "{check:?}");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_locked_data_folder_without_a_running_service_warns_for_a_standard_user() {
        let env = standard_user_windows_env(
            "data-skip-stopped",
            ServiceState::NotRunning {
                label: "stopped".to_string(),
            },
        );
        let check = check_data_dir_with(
            &env,
            DataDirWrite::SkippedNotElevated {
                error: "access denied (os error 5)".to_string(),
            },
        );
        assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
        assert!(check.detail.contains("stopped"), "{}", check.detail);
        assert!(check
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("net start BlackWall"));
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_modified_or_missing_decoy_still_warns_when_the_write_probe_was_skipped() {
        let env = standard_user_windows_env("data-skip-decoy", ServiceState::Running);
        let decoy = env.watch_dirs[0].join("!00_bw_canary_01.docx");
        std::fs::write(&decoy, b"PK\x03\x04payload written by something").expect("write");
        let check = check_data_dir_with(
            &env,
            DataDirWrite::SkippedNotElevated {
                error: "access denied (os error 5)".to_string(),
            },
        );
        assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
        assert!(
            check.detail.contains("differ from the pristine content"),
            "{}",
            check.detail
        );

        std::fs::remove_file(env.watch_dirs[0].join("zzz_bw_canary_03.pdf")).expect("remove");
        let missing = check_data_dir_with(
            &env,
            DataDirWrite::SkippedNotElevated {
                error: "access denied (os error 5)".to_string(),
            },
        );
        assert_eq!(missing.status, CheckStatus::Warn, "{missing:?}");
        assert!(missing.detail.contains("missing"), "{}", missing.detail);
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn an_elevated_or_other_write_failure_is_still_a_failure() {
        let env = standard_user_windows_env("data-unavailable", ServiceState::Running);
        let check = check_data_dir_with(
            &env,
            DataDirWrite::Unavailable {
                detail: "C:\\ProgramData\\BlackWall is not writable: access denied (os error 5)"
                    .to_string(),
            },
        );
        assert_eq!(check.status, CheckStatus::Fail, "{check:?}");
        assert!(check
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("SYSTEM and Administrators"));
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn the_json_document_carries_every_check_and_the_summary() {
        let env = healthy_env("json");
        let report = check_all(&env);
        let json = serde_json::to_value(&report).expect("json");
        assert_eq!(json["schema_version"], DOCTOR_SCHEMA_VERSION);
        assert_eq!(json["overall"], "WARN");
        assert_eq!(json["checks"].as_array().map(Vec::len), Some(17));
        let ids: Vec<&str> = json["checks"]
            .as_array()
            .expect("array")
            .iter()
            .map(|check| check["id"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(
            ids,
            vec![
                "kernel-port",
                "etw",
                "intel-db",
                "config-json",
                "font",
                "data-dir",
                "driver-staging",
                "isolation-state",
                "retention",
                "startup-lock",
                "intel-rules",
                "service-recovery",
                "firewall-engine",
                "crash-loop",
                "ipc-pipe",
                "allowlist-integrity",
                "read-canary"
            ]
        );
        assert_eq!(json["checks"][0]["status"], "WARN");
        assert!(json["passed"].as_u64().unwrap_or(0) > 0);
        // Schema 1 keeps its four counters and gains a fifth; a healthy run fixes nothing,
        // and a check that did nothing must not carry the field at all.
        assert_eq!(json["fixed"], 0, "nothing was repaired on a healthy host");
        assert!(
            json["checks"][0].get("fixed").is_none(),
            "a clean check omits the flag: {}",
            json["checks"][0]
        );

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_leftover_isolation_marker_is_a_warning_with_the_escape_hatch() {
        let env = healthy_env("isolation");
        let marker = crate::isolation::IsolationMarker::new(&env.quarantine_root);
        marker
            .write(&crate::isolation::IsolationState::engaged(
                "tray_button",
                "tray",
                12,
                now_ms(),
            ))
            .expect("marker");

        let report = check_all(&env);
        let check = find(&report, "isolation-state");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("tray_button"), "{check:?}");
        assert!(check
            .remediation
            .as_deref()
            .unwrap_or_default()
            .contains("--unisolate"));
        assert!(!report.has_failures(), "a leftover filter is never a FAIL");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_stale_startup_lock_is_reported_but_not_a_failure() {
        use blackwall_core::singleton::InstanceRecord;

        let env = healthy_env("lock");
        let config = crate::config::ServiceConfig::for_maintenance(&CliOptions {
            quarantine_dir: Some(env.quarantine_root.clone()),
            ..CliOptions::default()
        });
        let path = crate::instance::lock_path(&config);
        std::fs::create_dir_all(path.parent().expect("state")).expect("state");
        let record = InstanceRecord::new(4_294_967_000, "blackwall-svc.exe", now_ms());
        std::fs::write(&path, record.to_json()).expect("lock");

        let report = check_all(&env);
        let check = find(&report, "startup-lock");
        assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
        assert!(check.detail.contains("reclaimed"), "{check:?}");
        assert!(!report.has_failures());
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn an_over_budget_quarantine_is_reported_with_the_prune_hint() {
        let env = healthy_env("retention");
        for i in 0..70 {
            let dir = env.quarantine_root.join(format!("1700000{:06}-1", i));
            std::fs::create_dir_all(&dir).expect("incident");
        }
        let report = check_all(&env);
        let check = find(&report, "retention");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("budget"), "{check:?}");
        assert!(check
            .action
            .as_deref()
            .unwrap_or_default()
            .contains("--prune-only"));
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn the_environment_is_resolved_from_the_cli() {
        let options = CliOptions {
            intel_dir: Some(PathBuf::from("/tmp/bwdoctor/intel")),
            quarantine_dir: Some(PathBuf::from("/tmp/bwdoctor/Quarantine")),
            watch_dirs: vec![PathBuf::from("/tmp/bwdoctor/Protected")],
            allowlist_file: Some(PathBuf::from("/tmp/bwdoctor/allowlist.json")),
            no_repair: true,
            ..CliOptions::default()
        };
        let env = DoctorEnv::from_cli(&options);
        assert_eq!(env.data_dir, PathBuf::from("/tmp/bwdoctor"));
        assert_eq!(
            env.intel_db,
            PathBuf::from("/tmp/bwdoctor/intel/blackwall_intel.db")
        );
        assert_eq!(
            env.allowlist_file,
            PathBuf::from("/tmp/bwdoctor/allowlist.json")
        );
        assert!(env
            .decoy_registry
            .ends_with("Quarantine/watchdogs/registry.json"));
        assert!(!env.repair);
        // Never hard-code the host's elevation: a CI runner is an Administrator, a
        // developer shell usually is not. Assert the resolver, not the answer.
        assert_eq!(env.elevated, authz::process_is_elevated());
        assert_eq!(env.watch_dirs.len(), 1);
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 3: --doctor cleans a stale isolation nobody owns
    // -----------------------------------------------------------------------------------

    /// A purger that records what it was asked and answers with a fixed outcome.
    struct RecordingPurger {
        found: usize,
        fail: Option<String>,
        calls: std::cell::RefCell<Vec<bool>>,
    }

    impl RecordingPurger {
        fn new(found: usize) -> Self {
            Self {
                found,
                fail: None,
                calls: std::cell::RefCell::new(Vec::new()),
            }
        }

        fn failing(detail: &str) -> Self {
            Self {
                found: 0,
                fail: Some(detail.to_string()),
                calls: std::cell::RefCell::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<bool> {
            self.calls.borrow().clone()
        }
    }

    impl crate::isolation::FilterPurger for RecordingPurger {
        fn purge(&self, dry_run: bool) -> Result<crate::isolation::PurgeOutcome, String> {
            self.calls.borrow_mut().push(dry_run);
            if let Some(detail) = &self.fail {
                return Err(detail.clone());
            }
            Ok(crate::isolation::PurgeOutcome {
                filter_ids: (1..=self.found as u64).collect(),
                removed: if dry_run { 0 } else { self.found },
                sublayer_present: self.found > 0,
                sublayer_removed: !dry_run && self.found > 0,
                failures: Vec::new(),
                dry_run,
                budget_exceeded: false,
                elapsed_ms: 0,
            })
        }
    }

    fn marker_env(name: &str) -> (DoctorEnv, crate::isolation::IsolationMarker) {
        let mut env = healthy_env(name);
        env.elevated = true;
        std::fs::create_dir_all(&env.quarantine_root).expect("quarantine");
        let marker = crate::isolation::IsolationMarker::new(&env.quarantine_root);
        (env, marker)
    }

    /// A pid that cannot be running (the marker of a service that was killed).
    const DEAD_PID: u32 = 0x7FFF_FFF0;

    #[test]
    fn a_stale_isolation_is_cleaned_and_reported_as_fixed() {
        let (env, marker) = marker_env("iso-stale");
        let state = crate::isolation::IsolationState {
            service_pid: DEAD_PID,
            ..crate::isolation::IsolationState::engaged("tray_button", "tray", 12, 1_000)
        };
        marker.write(&state).expect("marker");

        let purger = RecordingPurger::new(12);
        let result = check_isolation_state_with(
            &env,
            &marker,
            marker.read(),
            &IsolationOwner {
                marker_service_pid: None,
                lock_service_pid: None,
            },
            &purger,
        );

        assert_eq!(result.id, "isolation-state");
        assert_eq!(result.status, CheckStatus::Warn, "{result:?}");
        assert!(result.detail.contains("FIXED"), "{}", result.detail);
        let action = result.action.unwrap_or_default();
        assert!(action.starts_with("FIXED"), "{action}");
        assert!(action.contains("12"), "{action}");
        assert!(!marker.exists(), "the marker is gone");
        assert_eq!(purger.calls(), vec![false], "one real purge, no dry run");
    }

    #[test]
    fn a_live_service_keeps_its_isolation() {
        let (env, marker) = marker_env("iso-live");
        marker
            .write(&crate::isolation::IsolationState::engaged(
                "tray_button",
                "tray",
                12,
                1_000,
            ))
            .expect("marker");
        let purger = RecordingPurger::new(12);
        let result = check_isolation_state_with(
            &env,
            &marker,
            marker.read(),
            &IsolationOwner {
                marker_service_pid: Some(4_242),
                lock_service_pid: None,
            },
            &purger,
        );

        assert_eq!(result.status, CheckStatus::Warn);
        assert!(
            result.detail.contains("nothing was changed"),
            "{}",
            result.detail
        );
        assert!(result.detail.contains("4242"), "{}", result.detail);
        assert!(result.action.is_none(), "nothing was changed");
        assert!(marker.exists(), "the live service still owns its isolation");
        assert!(purger.calls().is_empty(), "the filters were not touched");
    }

    #[test]
    fn without_repair_a_stale_isolation_is_only_reported() {
        let (mut env, marker) = marker_env("iso-norepair");
        env.repair = false;
        marker
            .write(&crate::isolation::IsolationState::engaged(
                "tray_button",
                "tray",
                12,
                1_000,
            ))
            .expect("marker");
        let purger = RecordingPurger::new(12);
        let result = check_isolation_state_with(
            &env,
            &marker,
            marker.read(),
            &IsolationOwner {
                marker_service_pid: None,
                lock_service_pid: None,
            },
            &purger,
        );

        assert_eq!(result.status, CheckStatus::Warn);
        assert!(result.action.is_none());
        assert!(result
            .remediation
            .unwrap_or_default()
            .contains("--unisolate"));
        assert!(marker.exists(), "no-repair means no-repair");
        assert!(purger.calls().is_empty());
    }

    #[test]
    fn a_damaged_marker_is_cleaned_too() {
        let (env, marker) = marker_env("iso-damaged");
        std::fs::create_dir_all(marker.path().parent().expect("state dir")).expect("state dir");
        std::fs::write(marker.path(), b"{\"schema_version\":1,").expect("half a marker");

        let purger = RecordingPurger::new(3);
        let result = check_isolation_state_with(
            &env,
            &marker,
            marker.read(),
            &IsolationOwner {
                marker_service_pid: None,
                lock_service_pid: None,
            },
            &purger,
        );
        assert_eq!(result.status, CheckStatus::Warn);
        assert!(result.detail.contains("FIXED"), "{}", result.detail);
        assert!(!marker.exists());
        // Hardening wave 22: the bytes are beside the name, not deleted with it.
        assert!(
            result
                .detail
                .contains("moved aside as host_isolation.json.corrupt-"),
            "{}",
            result.detail
        );
        let kept: Vec<String> = std::fs::read_dir(marker.path().parent().expect("state dir"))
            .expect("dir")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            kept.iter()
                .any(|name| name.starts_with("host_isolation.json.corrupt-")),
            "{kept:?}"
        );
    }

    #[test]
    fn an_oversized_marker_is_named_by_its_size_and_kept_when_it_is_cleaned() {
        // A four gibibyte `host_isolation.json` used to be read whole by every start and every
        // doctor run (`read_artifact_text` had no ceiling). Now the read refuses it before a
        // byte is read, the check says which number was too big, and the cleanup keeps the file
        // instead of deleting something it never read.
        let (env, marker) = marker_env("iso-oversize");
        std::fs::create_dir_all(marker.path().parent().expect("state dir")).expect("state dir");
        let file = std::fs::File::create(marker.path()).expect("create");
        file.set_len(blackwall_core::robust::MAX_ARTIFACT_BYTES + 1)
            .expect("grow");
        drop(file);

        let purger = RecordingPurger::new(1);
        let result = check_isolation_state_with(
            &env,
            &marker,
            marker.read(),
            &IsolationOwner {
                marker_service_pid: None,
                lock_service_pid: None,
            },
            &purger,
        );
        assert_eq!(result.status, CheckStatus::Warn, "{result:?}");
        assert!(
            result.detail.contains("larger than"),
            "the size is named: {}",
            result.detail
        );
        assert!(result.detail.contains("FIXED"), "{}", result.detail);
        assert!(!marker.exists());
        let kept: Vec<std::path::PathBuf> =
            std::fs::read_dir(marker.path().parent().expect("state"))
                .expect("dir")
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .map(|name| name.to_string_lossy().contains(".corrupt-"))
                        .unwrap_or(false)
                })
                .collect();
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert_eq!(
            std::fs::metadata(&kept[0]).expect("metadata").len(),
            blackwall_core::robust::MAX_ARTIFACT_BYTES + 1,
            "not one byte of it is lost"
        );
    }

    #[test]
    fn a_failed_cleanup_is_a_failure_with_a_reason() {
        let (env, marker) = marker_env("iso-fail");
        marker
            .write(&crate::isolation::IsolationState::engaged(
                "tray_button",
                "tray",
                12,
                1_000,
            ))
            .expect("marker");
        let purger = RecordingPurger::failing("FWP_E_ACCESS_DENIED");
        let result = check_isolation_state_with(
            &env,
            &marker,
            marker.read(),
            &IsolationOwner {
                marker_service_pid: None,
                lock_service_pid: None,
            },
            &purger,
        );
        assert_eq!(result.status, CheckStatus::Fail);
        assert!(
            result.detail.contains("FWP_E_ACCESS_DENIED"),
            "{}",
            result.detail
        );
        assert!(
            marker.exists(),
            "the marker stays so the next start retries"
        );
    }

    #[test]
    fn a_stray_filter_without_a_marker_is_removed_on_windows() {
        let (mut env, marker) = marker_env("iso-stray");
        // Pretend to be an elevated Windows host: the check is WFP-only.
        env.platform = "windows".to_string();
        let purger = RecordingPurger::new(4);
        let result = check_isolation_state_with(
            &env,
            &marker,
            marker.read(),
            &IsolationOwner {
                marker_service_pid: None,
                lock_service_pid: None,
            },
            &purger,
        );
        assert_eq!(result.status, CheckStatus::Warn);
        assert!(result.detail.contains("FIXED"), "{}", result.detail);
        assert_eq!(
            purger.calls(),
            vec![true, false],
            "one read-only enumeration, then the removal"
        );
    }

    #[test]
    fn a_clean_host_says_so_without_touching_the_engine() {
        let (env, marker) = marker_env("iso-clean");
        let purger = RecordingPurger::new(0);
        let result = check_isolation_state_with(
            &env,
            &marker,
            marker.read(),
            &IsolationOwner {
                marker_service_pid: None,
                lock_service_pid: None,
            },
            &purger,
        );
        // On this (non-Windows) host the stray check is not evaluated at all.
        assert_eq!(result.status, CheckStatus::Pass);
        assert!(purger.calls().is_empty());
    }

    #[test]
    fn only_a_real_repair_counts_as_fixed() {
        // A check that will fix something later (`--prune-only`, the 6-hour prune) carries an
        // action but changed nothing in this run: counting it would tell the user a repair
        // happened when it did not.
        let advisory = CheckResult::pass("retention", "long-run storage", "over budget")
            .with_action("the service prunes on start-up and every 6 hours");
        assert!(advisory.action.is_some());
        assert!(!advisory.fixed);

        let repaired = CheckResult::warn("intel-db", "db", "was corrupt")
            .with_fix("FIXED: moved the corrupt file aside");
        assert!(repaired.fixed);
        assert!(repaired
            .action
            .as_deref()
            .unwrap_or_default()
            .starts_with("FIXED"));

        // `with_action` after `with_fix` must not resurrect a false count either.
        let downgraded = repaired.clone().with_action("just a note");
        assert!(!downgraded.fixed, "an advisory never counts as a repair");
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 5: the eleventh check, `intel-rules`
    // -----------------------------------------------------------------------------------

    /// A healthy rule bundle: `rules.yar` + an audit document whose digest matches.
    fn write_bundle(dir: &Path, rules: &str) {
        std::fs::create_dir_all(dir).expect("rules dir");
        std::fs::write(dir.join(blackwall_intel::updater::ACTIVE_RULES_FILE), rules)
            .expect("rules");
    }

    fn write_audit(dir: &Path, rules: &str) {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(rules.as_bytes());
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let audit = format!(
            r#"{{"version":"2026.12.5","rules_bytes":{},"dry_run_rules":1,"active_dir":"{}","backup_dir":null,"applied_at":0,"rules_sha256":"{hex}","verified":true}}"#,
            rules.len(),
            dir.display().to_string().replace('\\', "\\\\")
        );
        std::fs::write(dir.join(blackwall_intel::updater::APPLIED_FILE), audit).expect("audit");
    }

    const RULES_V1: &str = "rule Smoke_One { strings: $a = \"BLACKWALL_W5\" condition: $a }\n";
    const RULES_V2: &str = "rule Smoke_Two { strings: $a = \"BLACKWALL_W5B\" condition: $a }\n";

    #[test]
    fn a_fresh_install_without_a_bundle_passes_and_says_so() {
        let env = healthy_env("rules-fresh");
        let check = check_intel_rules(&env);
        assert_eq!(check.status, CheckStatus::Pass, "{}", check.detail);
        assert!(check.detail.contains("built-in"), "{}", check.detail);
        assert!(!check.fixed);
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_healthy_bundle_passes_and_a_missing_last_good_copy_is_repaired() {
        let env = healthy_env("rules-healthy");
        write_bundle(&env.rules_root, RULES_V1);
        write_audit(&env.rules_root, RULES_V1);

        // Read-only: the copy is not created when repair is off.
        let mut read_only = env.clone();
        read_only.repair = false;
        let untouched = check_intel_rules(&read_only);
        assert_eq!(untouched.status, CheckStatus::Warn, "{}", untouched.detail);
        assert!(
            untouched.detail.contains("compiles"),
            "{}",
            untouched.detail
        );
        assert!(!untouched.fixed);
        assert!(!blackwall_intel::updater::good_root_for(&env.rules_root).exists());

        // Repairing: the verified bundle becomes the last known good copy.
        let repaired = check_intel_rules(&env);
        assert!(repaired.fixed, "{}", repaired.detail);
        assert_eq!(repaired.status, CheckStatus::Warn);
        assert!(repaired
            .action
            .as_deref()
            .unwrap_or_default()
            .contains("copied the verified bundle"));
        assert!(blackwall_intel::updater::good_root_for(&env.rules_root)
            .join(blackwall_intel::updater::ACTIVE_RULES_FILE)
            .is_file());

        // A second run has nothing left to do.
        let clean = check_intel_rules(&env);
        assert!(!clean.fixed, "{}", clean.detail);
        assert_eq!(clean.status, CheckStatus::Pass, "{}", clean.detail);
        assert!(clean.detail.contains("last known good=present"));
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_last_good_copy_that_does_not_compile_is_a_finding_and_is_replaced() {
        // Hardening wave 21: the copy exists, so nothing that only asks for the file notices
        // that the installation can no longer heal itself. The doctor compiles it.
        let env = healthy_env("rules-good-broken");
        write_bundle(&env.rules_root, RULES_V1);
        write_audit(&env.rules_root, RULES_V1);
        let good = blackwall_intel::updater::good_root_for(&env.rules_root);
        write_bundle(&good, RULES_V2);
        std::fs::write(
            good.join(blackwall_intel::updater::ACTIVE_RULES_FILE),
            "rule Broken { condition: garbage( }\n",
        )
        .expect("break the copy");

        let mut read_only = env.clone();
        read_only.repair = false;
        let reported = check_intel_rules(&read_only);
        assert_eq!(reported.status, CheckStatus::Warn, "{}", reported.detail);
        assert!(
            reported
                .detail
                .contains("last known good=present but does not compile"),
            "{}",
            reported.detail
        );
        assert!(!reported.fixed);

        let repaired = check_intel_rules(&env);
        assert!(repaired.fixed, "{}", repaired.detail);
        assert!(
            repaired
                .action
                .as_deref()
                .unwrap_or_default()
                .contains("replaced the last known good copy"),
            "{:?}",
            repaired.action
        );
        let state = blackwall_intel::updater::inspect_rule_set(&env.rules_root);
        assert!(state.has_good);
        assert!(state.good.is_ok(), "{:?}", state.good);
        let kept: Vec<PathBuf> = std::fs::read_dir(env.rules_root.parent().expect("parent"))
            .expect("dir")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().contains("rules.good.corrupt-"))
                    .unwrap_or(false)
            })
            .collect();
        assert_eq!(kept.len(), 1, "the broken copy is kept: {kept:?}");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_tampered_bundle_is_a_failure_and_repair_restores_the_last_good_copy() {
        let env = healthy_env("rules-tampered");
        write_bundle(&env.rules_root, RULES_V1);
        write_audit(&env.rules_root, RULES_V1);
        // A good copy of the *previous* rule set, then the active one edited under it.
        let good = blackwall_intel::updater::good_root_for(&env.rules_root);
        write_bundle(&good, RULES_V2);
        std::fs::write(
            env.rules_root
                .join(blackwall_intel::updater::ACTIVE_RULES_FILE),
            "rule Broken { condition: garbage( }\n",
        )
        .expect("tamper");

        let mut no_repair = env.clone();
        no_repair.repair = false;
        let reported = check_intel_rules(&no_repair);
        assert_eq!(reported.status, CheckStatus::Fail, "{}", reported.detail);
        assert!(reported.detail.contains("does not compile"));
        assert!(!reported.fixed);

        let repaired = check_intel_rules(&env);
        assert!(repaired.fixed, "{}", repaired.detail);
        assert!(
            repaired
                .action
                .as_deref()
                .unwrap_or_default()
                .contains("restored the last known good bundle"),
            "{:?}",
            repaired.action
        );
        // The active directory now holds the good rules, and the rollback is on the record.
        let active = std::fs::read_to_string(
            env.rules_root
                .join(blackwall_intel::updater::ACTIVE_RULES_FILE),
        )
        .expect("active rules");
        assert!(active.contains("Smoke_Two"), "{active}");
        assert!(blackwall_intel::updater::rollback_file_for(&env.rules_root).is_file());
        let failed: Vec<_> = std::fs::read_dir(env.rules_root.parent().expect("intel"))
            .expect("list")
            .flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("rules.failed-")
            })
            .collect();
        assert_eq!(failed.len(), 1, "the rejected bundle is kept, not deleted");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_broken_bundle_with_no_good_copy_is_moved_aside_not_left_in_place() {
        let env = healthy_env("rules-broken");
        write_bundle(&env.rules_root, "rule Broken { condition: garbage( }\n");

        let repaired = check_intel_rules(&env);
        assert!(repaired.fixed, "{}", repaired.detail);
        assert!(repaired
            .action
            .as_deref()
            .unwrap_or_default()
            .contains("moved the broken bundle"));
        assert!(!env.rules_root.exists(), "the broken folder must not stay");
        let kept: Vec<_> = std::fs::read_dir(env.rules_root.parent().expect("intel"))
            .expect("list")
            .flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("rules.failed-")
            })
            .collect();
        assert_eq!(kept.len(), 1, "it is kept for a post-mortem");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_rollback_record_is_reported_with_when_and_why() {
        let env = healthy_env("rules-rollback");
        write_bundle(&env.rules_root, RULES_V1);
        write_audit(&env.rules_root, RULES_V1);
        let record = serde_json::json!({
            "schema": 1,
            "at": 1_766_000_000i64,
            "reason": "the installed rule bundle did not load",
            "failed_dir": null,
            "restored_from_backup": true,
            "active_intact": true
        });
        std::fs::create_dir_all(env.rules_root.parent().expect("intel")).expect("intel");
        std::fs::write(
            blackwall_intel::updater::rollback_file_for(&env.rules_root),
            serde_json::to_vec(&record).expect("json"),
        )
        .expect("record");

        let check = check_intel_rules(&env);
        assert!(
            check.detail.contains("rollback is on the record"),
            "{}",
            check.detail
        );
        assert!(
            check.detail.contains("2025-12-17T19:33:20Z"),
            "{}",
            check.detail
        );
        assert!(check.detail.contains("did not load"), "{}", check.detail);
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn the_check_counts_in_the_report_and_in_the_fixed_total() {
        let env = healthy_env("rules-report");
        write_bundle(&env.rules_root, RULES_V1);
        write_audit(&env.rules_root, RULES_V1);
        let report = check_all(&env);
        let check = find(&report, "intel-rules");
        assert!(check.fixed, "a copied last-known-good counts as a repair");
        assert_eq!(report.fixed, 1, "only the rules check repaired anything");
        let json = serde_json::to_value(&report).expect("json");
        let rules = json["checks"]
            .as_array()
            .expect("array")
            .iter()
            .find(|check| check["id"] == "intel-rules")
            .expect("intel-rules in the document");
        assert_eq!(rules["fixed"], true);
        assert_eq!(rules["status"], "WARN");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 7: the `service-recovery` check (SCM read-back and re-apply)
    // -----------------------------------------------------------------------------------

    use crate::scm_hardening::{FailureAction, ObservedPlan, RecoveryQuery};

    /// A fake SCM: the answer it gives, the answer it gives *after* a successful re-apply, and
    /// how many times the repair was asked for.
    struct FakeRecovery {
        answer: RecoveryQuery,
        after: Option<RecoveryQuery>,
        reapply_error: Option<String>,
        reapplied: std::cell::Cell<usize>,
        reapply_asked: std::cell::Cell<usize>,
    }

    impl FakeRecovery {
        fn answering(answer: RecoveryQuery) -> Self {
            Self {
                answer,
                after: None,
                reapply_error: None,
                reapplied: std::cell::Cell::new(0),
                reapply_asked: std::cell::Cell::new(0),
            }
        }

        fn healing_to(mut self, after: RecoveryQuery) -> Self {
            self.after = Some(after);
            self
        }

        fn refusing(mut self, reason: &str) -> Self {
            self.reapply_error = Some(reason.to_string());
            self
        }
    }

    impl RecoveryBackend for FakeRecovery {
        fn query(&self, _service_name: &str) -> RecoveryQuery {
            if self.reapplied.get() > 0 {
                if let Some(after) = &self.after {
                    return after.clone();
                }
            }
            self.answer.clone()
        }

        fn reapply(&self, _service_name: &str) -> Result<(), String> {
            self.reapply_asked.set(self.reapply_asked.get() + 1);
            match &self.reapply_error {
                Some(reason) => Err(reason.clone()),
                None => {
                    self.reapplied.set(self.reapplied.get() + 1);
                    Ok(())
                }
            }
        }
    }

    fn exact_plan() -> ObservedPlan {
        let plan = crate::scm_hardening::RecoveryPlan::blackwall();
        ObservedPlan {
            ladder: plan.ladder.clone(),
            reset_period_secs: plan.reset_period_secs,
            fail_on_nonzero_exit: plan.fail_on_nonzero_exit,
        }
    }

    fn drifted_plan() -> ObservedPlan {
        // What `sc failure BlackWall reset= 86400 actions= restart/5000/restart/5000/restart/5000`
        // leaves behind — the MSI's three-action baseline.
        ObservedPlan {
            ladder: vec![(FailureAction::Restart, 5); 3],
            reset_period_secs: 86_400,
            fail_on_nonzero_exit: false,
        }
    }

    #[test]
    fn an_unreadable_scm_answer_is_reported_with_the_command_that_helps() {
        let env = healthy_env("recovery-windows-only");
        let check =
            check_service_recovery(&env, &FakeRecovery::answering(RecoveryQuery::WindowsOnly));
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("windows_only"), "{}", check.detail);
        assert!(check.detail.contains("restart/300s"), "{}", check.detail);
        assert!(check
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("--service-hardening"));
        assert!(!check.fixed);

        let check =
            check_service_recovery(&env, &FakeRecovery::answering(RecoveryQuery::NotInstalled));
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("not_installed"), "{}", check.detail);

        let check = check_service_recovery(
            &env,
            &FakeRecovery::answering(RecoveryQuery::Unreadable("access denied (5)".to_string())),
        );
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("access denied"), "{}", check.detail);
        assert!(check
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("elevated"));
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_ladder_the_scm_holds_exactly_is_a_pass() {
        let env = healthy_env("recovery-match");
        let check = check_service_recovery(
            &env,
            &FakeRecovery::answering(RecoveryQuery::Configured(exact_plan())),
        );
        assert_eq!(check.status, CheckStatus::Pass);
        assert!(check.detail.contains("restart/5s"), "{}", check.detail);
        assert!(check.detail.contains("restart/300s"), "{}", check.detail);
        assert!(check.detail.contains("non-zero exit"), "{}", check.detail);
        assert!(!check.fixed);
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_drifted_ladder_is_repaired_when_the_run_is_elevated_and_allowed_to_repair() {
        let mut env = healthy_env("recovery-repair");
        env.elevated = true;
        let backend = FakeRecovery::answering(RecoveryQuery::Configured(drifted_plan()))
            .healing_to(RecoveryQuery::Configured(exact_plan()));

        let check = check_service_recovery(&env, &backend);

        assert_eq!(check.status, CheckStatus::Warn, "still worth reporting");
        assert!(check.fixed, "the run changed the SCM: {check:?}");
        assert_eq!(backend.reapply_asked.get(), 1);
        let action = check.action.as_deref().unwrap_or("");
        assert!(action.contains("re-applied"), "{action}");
        assert!(
            action.contains("actions 3/5"),
            "the old state is recorded: {action}"
        );
        assert!(check.detail.contains("restart/300s"), "{}", check.detail);
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_drifted_ladder_without_permission_is_reported_not_attempted() {
        for (repair, elevated, expected) in [
            (true, false, "elevated"),
            (false, true, "--service-hardening"),
            (false, false, "--service-hardening"),
        ] {
            let mut env = healthy_env("recovery-nofix");
            env.repair = repair;
            env.elevated = elevated;
            let backend = FakeRecovery::answering(RecoveryQuery::Configured(drifted_plan()));

            let check = check_service_recovery(&env, &backend);

            assert_eq!(check.status, CheckStatus::Warn);
            assert!(!check.fixed, "nothing was changed");
            assert_eq!(backend.reapply_asked.get(), 0, "no write was attempted");
            assert!(check.detail.contains("actions 3/5"), "{}", check.detail);
            assert!(
                check
                    .remediation
                    .as_deref()
                    .unwrap_or("")
                    .contains(expected),
                "repair={repair} elevated={elevated}: {:?}",
                check.remediation
            );
            std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
        }
    }

    #[test]
    fn a_refused_or_ineffective_repair_does_not_claim_to_have_fixed_anything() {
        let mut env = healthy_env("recovery-refused");
        env.elevated = true;

        // The SCM refuses the write (a group policy, a locked-down account).
        let backend = FakeRecovery::answering(RecoveryQuery::Configured(drifted_plan()))
            .refusing("the SCM refused the recovery ladder (apply_failed)");
        let check = check_service_recovery(&env, &backend);
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(!check.fixed);
        assert!(check.detail.contains("re-apply failed"), "{}", check.detail);
        assert!(check
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("sc.exe failure BlackWall"));

        // The write was accepted but the SCM still reads differently afterwards: the report
        // must describe what is there, not what was attempted.
        let backend = FakeRecovery::answering(RecoveryQuery::Configured(drifted_plan()))
            .healing_to(RecoveryQuery::Configured(drifted_plan()));
        let check = check_service_recovery(&env, &backend);
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(!check.fixed, "an ineffective repair is not a repair");
        assert!(
            check.detail.contains("still reads differently"),
            "{}",
            check.detail
        );
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn the_twelfth_check_is_in_the_report_and_its_repair_counts() {
        let mut env = healthy_env("recovery-report");
        env.elevated = true;
        let backend = FakeRecovery::answering(RecoveryQuery::Configured(drifted_plan()))
            .healing_to(RecoveryQuery::Configured(exact_plan()));

        let report = check_all_with(&env, &backend);

        assert_eq!(report.checks.len(), 17);
        let check = find(&report, "service-recovery");
        assert!(check.fixed);
        assert_eq!(report.fixed, 1, "only the recovery check repaired anything");
        let json = serde_json::to_value(&report).expect("json");
        let recovery = json["checks"]
            .as_array()
            .expect("array")
            .iter()
            .find(|check| check["id"] == "service-recovery")
            .expect("service-recovery in the document");
        assert_eq!(recovery["fixed"], true);
        assert_eq!(recovery["status"], "WARN");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 13: the elevated repair's `--out` contract
    // -----------------------------------------------------------------------------------

    #[test]
    fn a_report_written_with_out_is_the_same_bytes_and_leaves_no_temp_file() {
        let dir = temp_dir("out-json");
        let path = dir.join("doctor.json");
        let text = r#"{"schema_version":1,"overall":"PASS","checks":[]}"#;

        write_report(&path, text).expect("write");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), text);

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "the atomic write leaves no temporary file: {leftovers:?}"
        );

        // A second write replaces the first (that is what the rename is for): the elevated
        // run must never append to, or leave, an older document.
        write_report(&path, r#"{"overall":"WARN"}"#).expect("replace");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            r#"{"overall":"WARN"}"#
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_missing_parent_folder_is_created_for_the_out_report() {
        let dir = temp_dir("out-parent");
        let path = dir.join("nested").join("deeper").join("doctor.json");
        write_report(&path, "{}").expect("write");
        assert!(path.is_file());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_failed_out_write_reports_the_error_and_leaves_nothing_behind() {
        let dir = temp_dir("out-fail");
        // A directory where the file should go: the rename cannot replace it.
        let path = dir.join("doctor.json");
        std::fs::create_dir_all(&path).expect("dir in the way");
        assert!(write_report(&path, "{}").is_err());
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            leftovers,
            vec!["doctor.json".to_string()],
            "the temporary file is removed when the rename fails"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    fn pipe_probe(
        lane: &'static str,
        state: crate::pipe_probe::LaneState,
    ) -> crate::pipe_probe::LaneProbe {
        crate::pipe_probe::LaneProbe {
            lane,
            pipe: format!(r"\\.\pipe\BlackWall{}", lane),
            state,
            holder: None,
            detail: String::new(),
        }
    }

    #[test]
    fn the_pipe_check_reads_its_own_name_as_a_pass() {
        use crate::pipe_probe::{LaneState, PipeHolder};

        let mut probe = pipe_probe("main", LaneState::Service);
        probe.holder = Some(PipeHolder {
            pid: 4242,
            image: Some(PathBuf::from(
                r"C:\Program Files\BlackWall\blackwall-svc.exe",
            )),
            elevated: Some(true),
            detail: None,
        });
        let (status, detail, hint) = lane_verdict(&probe);
        assert_eq!(status, CheckStatus::Pass, "{detail}");
        assert!(detail.contains("blackwall-svc.exe (pid 4242)"), "{detail}");
        assert!(hint.is_none());

        let (status, detail, _) = lane_verdict(&pipe_probe("control", LaneState::Clear));
        assert_eq!(status, CheckStatus::Pass);
        assert!(detail.contains("nothing holds"), "{detail}");
    }

    #[test]
    fn somebody_else_holding_the_pipe_is_a_failure_with_a_way_out() {
        use crate::pipe_probe::{LaneState, PipeHolder};

        let mut probe = pipe_probe("control", LaneState::Impostor);
        probe.holder = Some(PipeHolder {
            pid: 5151,
            image: Some(PathBuf::from(r"C:\Users\me\Downloads\tool.exe")),
            elevated: Some(false),
            detail: None,
        });
        let (status, detail, hint) = lane_verdict(&probe);
        assert_eq!(status, CheckStatus::Fail);
        assert!(detail.contains("served by another program"), "{detail}");
        assert!(detail.contains("pid 5151"), "{detail}");
        assert!(
            hint.expect("a hint").contains("Get-Process"),
            "the hint names the step that finds the program"
        );
        // The sentence must not claim protection stopped: only the lane is unusable.
        assert!(
            detail.contains("cannot show or control protection"),
            "{detail}"
        );
    }

    #[test]
    fn an_unreadable_holder_is_a_warning_not_a_failure() {
        use crate::pipe_probe::LaneState;

        let mut probe = pipe_probe("main", LaneState::Unknown);
        probe.detail = "OpenProcess(4242): Access is denied.".to_string();
        let (status, detail, hint) = lane_verdict(&probe);
        assert_eq!(status, CheckStatus::Warn);
        assert!(detail.contains("could not be read"), "{detail}");
        assert!(detail.contains("Access is denied"), "{detail}");
        assert!(hint.expect("a hint").contains("elevated"));
    }

    #[test]
    fn the_pipe_check_is_in_the_report_and_never_fails_without_pipes() {
        // Off Windows there are no named pipes, so the check must be a WARN that says so —
        // never a FAIL (an honest "not evaluated", the rule the ETW check follows).
        let env = healthy_env("ipc-pipe-report");
        let report = check_all(&env);
        let check = find(&report, "ipc-pipe");
        if env.is_windows() {
            assert_ne!(check.status, CheckStatus::Fail, "{:?}", check.detail);
        } else {
            assert_eq!(check.status, CheckStatus::Warn);
            assert!(check.detail.contains("not evaluated"), "{}", check.detail);
        }
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    /// Writes an `ipc-lanes.json` record for the audit tests.
    fn write_lane_audit(
        env: &DoctorEnv,
        updated_ms: u64,
        lanes: &[(&str, &str, u32, u32, u32)],
        squat: Option<(u64, u32, &str)>,
    ) {
        use crate::pipe_audit::{AuditFile, LaneRecord};
        let file = AuditFile {
            schema_version: 1,
            updated_ms,
            interval_s: 60,
            cycles: 12,
            lanes: lanes
                .iter()
                .map(|(lane, verdict, served, samples, cycles)| LaneRecord {
                    lane: lane.to_string(),
                    pipe: format!(r"\\.\pipe\BlackWall{lane}"),
                    verdict: verdict.to_string(),
                    served: *served,
                    samples: *samples,
                    cycles: *cycles,
                    since_ms: updated_ms.saturating_sub(60_000),
                    holder_pid: (*verdict == "impostor").then_some(5151),
                    holder_image: (*verdict == "impostor")
                        .then(|| r"C:\Temp\grantadmin.exe".to_string()),
                    holder_elevated: (*verdict == "impostor").then_some(false),
                    last_squat_ms: squat.map(|(at, _, _)| at),
                    last_squat_pid: squat.map(|(_, pid, _)| pid),
                    last_squat_image: squat.map(|(_, _, image)| image.to_string()),
                    detail: String::new(),
                })
                .collect(),
            squats: squat
                .map(|(at, pid, image)| {
                    vec![crate::pipe_audit::SquatEvent {
                        lane: "control".to_string(),
                        pid,
                        image: image.to_string(),
                        elevated: None,
                        at_ms: at,
                        detail: String::new(),
                    }]
                })
                .unwrap_or_default(),
        };
        let path = crate::pipe_audit::path_in(&env.data_dir);
        std::fs::write(&path, serde_json::to_vec_pretty(&file).expect("json"))
            .expect("audit record");
    }

    #[test]
    fn a_fresh_audit_that_saw_a_squatted_lane_is_a_failure_on_its_own() {
        // The live probe may find the lanes ours (the stranger answered a minute ago and is
        // gone); the record is what makes the difference visible.
        let env = healthy_env("audit-squat");
        write_lane_audit(
            &env,
            1_000_000,
            &[("main", "ours", 3, 3, 12), ("control", "impostor", 2, 3, 4)],
            Some((1_000_000, 5151, r"C:\Temp\grantadmin.exe")),
        );
        let (status, detail) = audit_view(&env.data_dir, &[], 1_030_000);
        assert_eq!(status, CheckStatus::Fail, "{detail}");
        assert!(
            detail.contains("answering the control lane at runtime"),
            "{detail}"
        );
        assert!(detail.contains("grantadmin.exe"), "{detail}");
        assert!(detail.contains("main=ours 3/3"), "{detail}");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_stranger_that_left_is_remembered_as_a_warning_with_its_age() {
        let env = healthy_env("audit-squat-left");
        // The record is old, and the lanes are ours again: the squat is history, not a state.
        write_lane_audit(
            &env,
            1_000_000,
            &[("main", "ours", 3, 3, 40), ("control", "ours", 3, 3, 40)],
            Some((1_000_000, 5151, r"C:\Temp\grantadmin.exe")),
        );
        let (status, detail) = audit_view(&env.data_dir, &[], 1_000_000 + 60 * 60 * 1_000);
        assert_eq!(status, CheckStatus::Warn, "{detail}");
        assert!(detail.contains("1 hour(s) ago"), "{detail}");
        assert!(detail.contains("grantadmin.exe"), "{detail}");

        // Older than the memory window: the record keeps it, the doctor stops repeating it.
        let (status, detail) = audit_view(
            &env.data_dir,
            &[],
            1_000_000 + crate::pipe_audit::SQUAT_MEMORY_MS + 60_000,
        );
        assert_eq!(status, CheckStatus::Pass, "{detail}");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_busy_lane_after_a_sighting_is_not_called_ours() {
        let env = healthy_env("audit-squat-busy");
        write_lane_audit(
            &env,
            1_000_000,
            &[("main", "vacant", 0, 3, 2), ("control", "busy", 0, 3, 2)],
            Some((1_000_000, 5151, r"C:\Temp\grantadmin.exe")),
        );
        let (_, detail) = audit_view(&env.data_dir, &[], 1_000_000);
        assert!(detail.contains("answered the control lane"), "{detail}");
        assert!(!detail.contains("ours now"), "{detail}");
        assert!(detail.contains("read that lane as busy"), "{detail}");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_record_that_stopped_while_the_service_still_serves_is_a_warning() {
        let env = healthy_env("audit-stale");
        write_lane_audit(
            &env,
            1_000_000,
            &[("main", "ours", 3, 3, 40), ("control", "ours", 3, 3, 40)],
            None,
        );
        let live = vec![pipe_probe("main", crate::pipe_probe::LaneState::Service)];
        let (status, detail) = audit_view(&env.data_dir, &live, 1_000_000 + 10 * 60 * 1_000);
        assert_eq!(status, CheckStatus::Warn, "{detail}");
        assert!(
            detail.contains("has not audited its lanes since 10 minute(s) ago"),
            "{detail}"
        );

        // The same stale record with no service on any lane is the ordinary "the service is
        // not running" case the live probe already reported; it is not a second complaint.
        let (status, _) = audit_view(
            &env.data_dir,
            &[pipe_probe("main", crate::pipe_probe::LaneState::Clear)],
            1_000_000 + 10 * 60 * 1_000,
        );
        assert_eq!(status, CheckStatus::Pass);
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_vacant_lane_in_the_record_is_a_warning_and_a_missing_record_is_not() {
        let env = healthy_env("audit-vacant");
        let (status, detail) = audit_view(&env.data_dir, &[], 1_000_000);
        assert_eq!(status, CheckStatus::Pass, "{detail}");
        assert!(detail.contains("no runtime record yet"), "{detail}");

        write_lane_audit(
            &env,
            1_000_000,
            &[("main", "vacant", 0, 3, 3), ("control", "ours", 3, 3, 12)],
            None,
        );
        let (status, detail) = audit_view(&env.data_dir, &[], 1_030_000);
        assert_eq!(status, CheckStatus::Warn, "{detail}");
        assert!(detail.contains("main lane vacant"), "{detail}");
        assert!(detail.contains("0 served"), "{detail}");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_damaged_record_is_reported_rather_than_read_as_absent() {
        let env = healthy_env("audit-damaged");
        let path = crate::pipe_audit::path_in(&env.data_dir);
        std::fs::write(&path, b"{\"schema_version\":1,").expect("write");
        let (status, detail) = audit_view(&env.data_dir, &[], 1_000_000);
        assert_eq!(status, CheckStatus::Warn, "{detail}");
        assert!(detail.contains("could not be read"), "{detail}");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn a_healthy_record_names_both_lanes_and_passes() {
        let env = healthy_env("audit-healthy");
        write_lane_audit(
            &env,
            1_000_000,
            &[("main", "ours", 3, 3, 12), ("control", "ours", 3, 3, 12)],
            None,
        );
        let (status, detail) = audit_view(&env.data_dir, &[], 1_030_000);
        assert_eq!(status, CheckStatus::Pass, "{detail}");
        assert!(
            detail.starts_with("audit: main=ours 3/3, control=ours 3/3"),
            "{detail}"
        );
        assert!(detail.contains("every 60 s"), "{detail}");
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn the_human_report_is_the_same_text_with_or_without_out() {
        let env = healthy_env("out-human");
        let report = check_all(&env);
        let text = human_report(&report);
        assert!(text.starts_with("BlackWall doctor — schema"));
        assert!(text.contains("summary: "));
        assert!(text.contains("overall "));
        assert!(text.lines().count() >= report.checks.len());
        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }
}
