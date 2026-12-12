//! `blackwall-svc --doctor` — preflight, self-diagnostics and the self-healing fallbacks.
//!
//! Seven checks, each answering one question the service needs a "yes" to before it can
//! claim to protect anything:
//!
//! | id | question |
//! | :--- | :--- |
//! | `kernel-port` | is `\BlackWallFltPort` reachable (is the signed driver loaded)? |
//! | `etw` | can this process open the `Kernel-Process` ETW session? |
//! | `intel-db` | is `blackwall_intel.db` structurally sound? |
//! | `config-json` | are `allowlist.json` and `registry.json` parseable? |
//! | `font` | is a Korean font available for the dashboard? |
//! | `data-dir` | is `%ProgramData%\BlackWall` writable, and are the decoys intact? |
//! | `driver-staging` | is a signed `blackwall_flt.sys` staged in Program Files? |
//! | `isolation-state` | did a previous run leave the host isolated? |
//! | `retention` | are the logs and the quarantine within their long-run budget? |
//! | `startup-lock` | does another BlackWall service hold this data folder? |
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
        }
    }

    fn warn(id: &'static str, title: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Warn,
            remediation: None,
            action: None,
            ..Self::pass(id, title, detail)
        }
    }

    fn fail(id: &'static str, title: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Fail,
            remediation: None,
            action: None,
            ..Self::pass(id, title, detail)
        }
    }

    fn with_remediation(mut self, hint: impl Into<String>) -> Self {
        self.remediation = Some(hint.into());
        self
    }

    fn with_action(mut self, action: impl Into<String>) -> Self {
        self.action = Some(action.into());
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
    /// Quarantine root (`%ProgramData%\BlackWall\Quarantine`).
    pub quarantine_root: PathBuf,
    /// The service log, when one is configured.
    pub log_file: Option<PathBuf>,
    /// Repair corrupt files (rename them aside and re-initialise).
    pub repair: bool,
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
            data_dir,
            intel_db: intel_dir.join(blackwall_intel::DB_FILE_NAME),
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
            log_file: options.log_file.clone(),
            repair: !options.no_repair,
        }
    }

    /// `true` when the checks run on Windows (kernel/ETW/ACL checks are meaningful).
    pub fn is_windows(&self) -> bool {
        self.platform.eq_ignore_ascii_case("windows")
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

/// Runs all ten checks.
pub fn check_all(env: &DoctorEnv) -> DoctorReport {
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
        checks,
    }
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
    }
}

/// 2. ETW real-time session precondition.
fn check_etw(env: &DoctorEnv) -> CheckResult {
    if !env.is_windows() {
        return CheckResult::warn("etw", "ETW telemetry", "not evaluated: ETW is Windows-only");
    }
    if env.elevated {
        CheckResult::pass(
            "etw",
            "ETW telemetry",
            "elevated token: the Kernel-Process / Kernel-File real-time session can be opened (the service logs etw_started)",
        )
    } else {
        CheckResult::fail(
            "etw",
            "ETW telemetry",
            "not elevated: opening a Kernel-Process real-time session needs Administrator",
        )
        .with_remediation(r#"run from an elevated prompt: Start-Process blackwall-svc -Verb RunAs -ArgumentList "--doctor""#)
    }
}

/// 3. `intel.db` integrity, with the backup-and-rebuild fallback.
fn check_intel_db(env: &DoctorEnv) -> CheckResult {
    use blackwall_intel::db::{quarantine_and_rebuild, quick_check, DbHealth};

    match quick_check(&env.intel_db) {
        DbHealth::Ok => CheckResult::pass(
            "intel-db",
            "threat-intel database",
            format!("PRAGMA quick_check: ok ({})", env.intel_db.display()),
        ),
        DbHealth::Missing => CheckResult::warn(
            "intel-db",
            "threat-intel database",
            format!(
                "no database yet at {} (created on first start; detection runs from an empty set meanwhile)",
                env.intel_db.display()
            ),
        ),
        DbHealth::Corrupt(reason) => {
            if !env.repair {
                return CheckResult::fail(
                    "intel-db",
                    "threat-intel database",
                    format!("corrupt ({}): {reason}", env.intel_db.display()),
                )
                .with_remediation("re-run without --no-repair to quarantine it and rebuild");
            }
            match quarantine_and_rebuild(&env.intel_db, &stamp()) {
                Ok(backup) => CheckResult::warn(
                    "intel-db",
                    "threat-intel database",
                    format!(
                        "was corrupt ({reason}); a fresh database was created at {}",
                        env.intel_db.display()
                    ),
                )
                .with_action(format!("moved the corrupt file to {}", backup.display())),
                Err(err) => CheckResult::fail(
                    "intel-db",
                    "threat-intel database",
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
        result = result.with_action(actions.join("; "));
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
    // throw away the user's answered false positives.
    let text = match blackwall_core::robust::read_artifact_text(path) {
        Ok(artifact) => artifact.text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return JsonState::Missing,
        Err(err) => {
            return JsonState::Corrupt(blackwall_core::robust::describe_io_error(&err));
        }
    };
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

/// 6. Data directory permissions and decoy integrity.
fn check_data_dir(env: &DoctorEnv) -> CheckResult {
    let mut problems = Vec::new();

    let mut writable = true;
    if let Err(err) = std::fs::create_dir_all(&env.data_dir) {
        writable = false;
        problems.push(format!(
            "{} cannot be created: {err}",
            env.data_dir.display()
        ));
    } else {
        let probe = env
            .data_dir
            .join(format!(".doctor-probe-{}", std::process::id()));
        match std::fs::write(&probe, b"blackwall") {
            Ok(()) => {
                let _ = std::fs::remove_file(&probe);
            }
            Err(err) => {
                writable = false;
                problems.push(format!("{} is not writable: {err}", env.data_dir.display()));
            }
        }
    }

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

    if !writable {
        return CheckResult::fail("data-dir", "data directory", problems.join("; "))
            .with_remediation(
                "grant SYSTEM and Administrators full control of %ProgramData%\\BlackWall (the installer does this)",
            );
    }

    let mut detail = format!(
        "{} is writable; {}/{} decoys intact in {} watch folder(s)",
        env.data_dir.display(),
        total - missing.len() - modified.len(),
        total,
        env.watch_dirs.len()
    );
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

    if modified.is_empty() && missing.is_empty() {
        CheckResult::pass("data-dir", "data directory", detail)
    } else {
        CheckResult::warn("data-dir", "data directory", detail).with_remediation(
            "start the service once so it deploys the decoys; a changed decoy means something wrote to it (check the quarantine folder)",
        )
    }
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

/// 8. Host isolation left behind by a previous run.
///
/// The WFP filters live in a dynamic session and die with the process, so this check cannot
/// look at them (that needs the WFP engine and elevation). What it *can* read is the marker:
/// a marker that exists means the previous run died while isolated, which the next start
/// cleans up and which the user should know about — being cut off from the internet with no
/// explanation is the worst possible surprise for a security tool.
fn check_isolation_state(env: &DoctorEnv) -> CheckResult {
    let marker = crate::isolation::IsolationMarker::new(&env.quarantine_root);
    match marker.read() {
        crate::isolation::MarkerRead::Missing => CheckResult::pass(
            "isolation-state",
            "host isolation state",
            format!("no isolation recorded at {}", marker.path().display()),
        ),
        crate::isolation::MarkerRead::Active(state) => CheckResult::warn(
            "isolation-state",
            "host isolation state",
            format!(
                "a previous run (pid {}) isolated the host {} s ago: {}. The next start removes any leftover filters",
                state.service_pid,
                state.age_ms(now_ms()) / 1000,
                state.reason
            ),
        )
        .with_remediation(
            "run `blackwall-svc --unisolate` from an elevated prompt now, or reboot (the filters are session-scoped)",
        ),
        crate::isolation::MarkerRead::Damaged { detail } => CheckResult::warn(
            "isolation-state",
            "host isolation state",
            format!("the isolation marker at {} is unreadable: {detail}", marker.path().display()),
        )
        .with_remediation("run `blackwall-svc --unisolate` to clear any leftover filter and the marker"),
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

/// Runs the doctor, prints the report and returns the process exit code.
pub fn run(options: &CliOptions) -> u8 {
    let env = DoctorEnv::from_cli(options);
    let report = check_all(&env);

    if options.json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(err) => {
                eprintln!("[doctor] cannot serialise the report: {err}");
                return crate::recover_cli::EXIT_USAGE;
            }
        }
    } else {
        print_human(&report);
    }

    if report.has_failures() {
        EXIT_DOCTOR_FAIL
    } else {
        0
    }
}

fn print_human(report: &DoctorReport) {
    println!(
        "BlackWall doctor — schema {} platform={} elevated={}",
        report.schema_version, report.platform, report.elevated
    );
    for check in &report.checks {
        println!(
            "{:<4}  {:<15} {}",
            check.status.name(),
            check.id,
            check.detail
        );
        if let Some(hint) = &check.remediation {
            println!("      hint: {hint}");
        }
        if let Some(action) = &check.action {
            println!("      did:  {action}");
        }
    }
    println!(
        "summary: {} pass, {} warn, {} fail — overall {}",
        report.passed,
        report.warned,
        report.failed,
        report.overall.name()
    );
    if let Some(reason) = report
        .checks
        .iter()
        .find(|check| check.status == CheckStatus::Fail)
        .map(|check| check.id)
    {
        println!("first failure: {reason}");
    }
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
            data_dir: data.clone(),
            intel_db: data.join("intel").join(blackwall_intel::DB_FILE_NAME),
            allowlist_file: data.join("allowlist.json"),
            decoy_registry: data.join("watchdogs").join("registry.json"),
            fonts_dir: fonts,
            driver_dir: dir.join("driver"),
            watch_dirs: vec![watch],
            quarantine_root: data.join("Quarantine"),
            log_file: None,
            repair: true,
        }
    }

    fn find<'a>(report: &'a DoctorReport, id: &str) -> &'a CheckResult {
        report
            .checks
            .iter()
            .find(|check| check.id == id)
            .unwrap_or_else(|| panic!("no check {id}"))
    }

    #[test]
    fn a_healthy_linux_host_reports_only_warnings() {
        let env = healthy_env("healthy");
        let report = check_all(&env);

        assert_eq!(report.schema_version, DOCTOR_SCHEMA_VERSION);
        assert_eq!(report.checks.len(), 10);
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
    fn an_unwritable_data_directory_fails() {
        let dir = temp_dir("unwritable");
        let blocker = dir.join("blocked");
        // A *file* where the directory should be: `create_dir_all` cannot succeed.
        std::fs::write(&blocker, b"file").expect("write");
        let env = DoctorEnv {
            platform: "unix".to_string(),
            elevated: false,
            data_dir: blocker.clone(),
            intel_db: blocker.join("intel").join(blackwall_intel::DB_FILE_NAME),
            allowlist_file: blocker.join("allowlist.json"),
            decoy_registry: blocker.join("registry.json"),
            fonts_dir: blocker.clone(),
            driver_dir: blocker.clone(),
            watch_dirs: vec![blocker.clone()],
            quarantine_root: blocker.clone(),
            log_file: None,
            repair: true,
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

        env.elevated = false;
        let report = check_all(&env);
        let not_elevated = find(&report, "etw");
        assert_eq!(not_elevated.status, CheckStatus::Fail);
        assert!(not_elevated
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("RunAs"));

        std::fs::remove_dir_all(env.data_dir.parent().expect("root")).ok();
    }

    #[test]
    fn the_json_document_carries_every_check_and_the_summary() {
        let env = healthy_env("json");
        let report = check_all(&env);
        let json = serde_json::to_value(&report).expect("json");
        assert_eq!(json["schema_version"], DOCTOR_SCHEMA_VERSION);
        assert_eq!(json["overall"], "WARN");
        assert_eq!(json["checks"].as_array().map(Vec::len), Some(10));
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
                "startup-lock"
            ]
        );
        assert_eq!(json["checks"][0]["status"], "WARN");
        assert!(json["passed"].as_u64().unwrap_or(0) > 0);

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
}
