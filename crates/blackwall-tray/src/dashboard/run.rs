//! The one place the dashboard starts a child process.
//!
//! Two of the three tabs need a `blackwall-svc.exe` answer that is not on the IPC pipe:
//! `--recover … --json` and `--doctor … --json`. Both are one-shot commands that print one
//! JSON document and exit, so the tray runs them as a child of *itself* (the user's token,
//! Session 1) and parses stdout — the same command the user would type.
//!
//! ```text
//! tray ──spawn──▶ blackwall-svc --doctor --json ──stdout──▶ DoctorView ──▶ egui
//! ```
//!
//! Everything here is platform independent and injectable ([`Runner`]): the Windows smoke
//! test drives the real process through `--print-recover` / `--print-doctor`, while the unit
//! tests feed in canned JSON so the parsers and argument lists are proven on Linux too.
//!
//! Which binary: the installed tray sits next to the service in `%ProgramFiles%\BlackWall`,
//! and a development build sits next to it in `target\release`, so a sibling lookup covers
//! both. `BLACKWALL_SVC_EXE` overrides it for tests and unusual installations.

#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::doctor::DoctorView;
use super::recover::{RecoverRequestModel, RecoverView};

/// Environment variable that points at a specific `blackwall-svc` binary.
pub const SVC_ENV: &str = "BLACKWALL_SVC_EXE";

/// Executable name of the service on this platform.
pub const fn svc_exe_name() -> &'static str {
    if cfg!(windows) {
        "blackwall-svc.exe"
    } else {
        "blackwall-svc"
    }
}

/// Resolved path of `blackwall-svc`.
pub fn svc_program() -> PathBuf {
    if let Some(explicit) = std::env::var_os(SVC_ENV) {
        return PathBuf::from(explicit);
    }
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let program_files = std::env::var_os("ProgramFiles").map(PathBuf::from);
    svc_program_from(exe_dir.as_deref(), program_files.as_deref())
}

/// Resolution rule with the environment passed in, so it is testable.
///
/// Order: a sibling of the running executable, then `%ProgramFiles%\BlackWall`, then the
/// bare name (which makes the child fail with a clear "not found" instead of silently
/// running the wrong thing).
pub fn svc_program_from(exe_dir: Option<&Path>, program_files: Option<&Path>) -> PathBuf {
    let name = svc_exe_name();
    if let Some(dir) = exe_dir {
        let sibling = dir.join(name);
        if sibling.is_file() {
            return sibling;
        }
    }
    if let Some(root) = program_files {
        let installed = root.join("BlackWall").join(name);
        if installed.is_file() {
            return installed;
        }
    }
    exe_dir
        .map(|dir| dir.join(name))
        .unwrap_or_else(|| PathBuf::from(name))
}

/// What one child process produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Exit code (`-1` when the child was killed by a signal or by the deadline).
    pub code: i32,
    /// Everything on stdout.
    pub stdout: String,
    /// Everything on stderr.
    pub stderr: String,
    /// `true` when the child was still running at the deadline and had to be killed.
    pub timed_out: bool,
}

impl CommandOutput {
    /// Prints `stderr`, or the head of `stdout`, as one short line for the UI.
    pub fn describe_failure(&self) -> String {
        if self.timed_out {
            return format!(
                "blackwall-svc did not finish within {} s and was stopped",
                deadline_secs()
            );
        }
        let stderr = self.stderr.trim();
        let message = if !stderr.is_empty() {
            stderr
        } else {
            self.stdout.trim()
        };
        let head: String = message.chars().take(220).collect();
        if head.is_empty() {
            format!("blackwall-svc exited {} without output", self.code)
        } else {
            format!("blackwall-svc exited {}: {head}", self.code)
        }
    }
}

/// Default deadline for one `--recover` / `--doctor` child, in seconds.
///
/// A folder of 4 096 encrypted files at 256 MiB each is already bounded by the scan budget;
/// this deadline exists so a *wedged* child (a locked driver, an antivirus holding the
/// binary) cannot leave the wizard spinning forever. It is generous because killing a
/// recovery half-way is worse than waiting.
pub const DEFAULT_DEADLINE_SECS: u64 = 600;

fn deadline_secs() -> u64 {
    std::env::var("BLACKWALL_SVC_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .unwrap_or(DEFAULT_DEADLINE_SECS)
}

/// Runs a program; the dashboard uses [`ProcessRunner`], the tests use a fake.
pub trait Runner {
    /// Runs `program` with `args` and waits for it.
    fn run(&self, program: &Path, args: &[String]) -> Result<CommandOutput, String>;
}

/// The real runner: `std::process::Command`, no shell, no window.
///
/// Runs on a worker thread so [`Runner::run`] can enforce the deadline: stdout and stderr
/// are drained by the child's own pipes, and a child that outlives [`deadline_secs`] is
/// killed and reported as `timed_out`. That is what keeps the dashboard responsive when the
/// service binary is half-installed or blocked by another product's filter driver.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessRunner;

impl Runner for ProcessRunner {
    fn run(&self, program: &Path, args: &[String]) -> Result<CommandOutput, String> {
        let mut child = std::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|err| format!("{}: {err}", program.display()))?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        // Two readers so a child that fills one pipe cannot dead-lock on the other.
        let out_reader = std::thread::spawn(move || read_all(stdout));
        let err_reader = std::thread::spawn(move || read_all(stderr));

        let deadline = std::time::Duration::from_secs(deadline_secs());
        let started = std::time::Instant::now();
        let mut timed_out = false;
        let code = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.code().unwrap_or(-1),
                Ok(None) => {}
                Err(err) => {
                    return Err(format!("{}: {err}", program.display()));
                }
            }
            if started.elapsed() >= deadline {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break -1;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        };

        Ok(CommandOutput {
            code,
            stdout: out_reader.join().unwrap_or_default(),
            stderr: err_reader.join().unwrap_or_default(),
            timed_out,
        })
    }
}

fn read_all(source: Option<impl std::io::Read>) -> String {
    let Some(mut source) = source else {
        return String::new();
    };
    let mut buffer = Vec::new();
    let _ = source.read_to_end(&mut buffer);
    String::from_utf8_lossy(&buffer).into_owned()
}

/// Arguments for one `--doctor` run.
pub fn doctor_args(repair: bool) -> Vec<String> {
    let mut args = vec!["--doctor".to_string(), "--json".to_string()];
    if !repair {
        args.push("--no-repair".to_string());
    }
    args
}

/// Runs `--doctor` and returns the raw JSON document.
///
/// The exit code is `1` when a check failed, and that document is still the answer, so the
/// code is only an error when nothing parseable came back.
pub fn doctor_json(runner: &dyn Runner, program: &Path, repair: bool) -> Result<Value, String> {
    let output = runner.run(program, &doctor_args(repair))?;
    parse_json(&output, "doctor")
}

/// Runs the recovery assistant and returns the raw JSON document.
pub fn recover_json(
    runner: &dyn Runner,
    program: &Path,
    request: &RecoverRequestModel,
) -> Result<Value, String> {
    let output = runner.run(program, &request.args())?;
    parse_json(&output, "recover")
}

/// Parses the one JSON document a `--json` run prints.
fn parse_json(output: &CommandOutput, label: &str) -> Result<Value, String> {
    let text = output.stdout.trim();
    if text.is_empty() {
        return Err(output.describe_failure());
    }
    serde_json::from_str::<Value>(text).map_err(|err| {
        format!(
            "{label} JSON: {err} ({})",
            output
                .describe_failure()
                .chars()
                .take(160)
                .collect::<String>()
        )
    })
}

/// Runs `--doctor` and builds the tab's view model.
pub fn run_doctor(runner: &dyn Runner, program: &Path, repair: bool) -> DoctorView {
    match doctor_json(runner, program, repair) {
        Ok(document) => DoctorView::from_document(&document, String::new()),
        Err(err) => DoctorView::failed(err),
    }
}

/// Runs the recovery assistant and builds the tab's view model.
pub fn run_recover(
    runner: &dyn Runner,
    program: &Path,
    request: &RecoverRequestModel,
) -> RecoverView {
    let view = RecoverView::new().with_incident(&request.incident_dir.to_string_lossy());
    let view = match &request.scan_dir {
        Some(dir) => view.with_scan_dir(&dir.to_string_lossy()),
        None => view,
    };
    match recover_json(runner, program, request) {
        Ok(document) => {
            let mut view = view;
            view.apply_document(&document, String::new(), !request.dry_run);
            view
        }
        Err(err) => view.failed(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A runner that replays one canned answer and records the call.
    struct Fake {
        output: Result<CommandOutput, String>,
        calls: RefCell<Vec<(PathBuf, Vec<String>)>>,
    }

    impl Fake {
        fn ok(stdout: &str) -> Self {
            Self {
                output: Ok(CommandOutput {
                    code: 0,
                    stdout: stdout.to_string(),
                    stderr: String::new(),
                    timed_out: false,
                }),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn failing(stderr: &str, code: i32) -> Self {
            Self {
                output: Ok(CommandOutput {
                    code,
                    stdout: String::new(),
                    stderr: stderr.to_string(),
                    timed_out: false,
                }),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn last_args(&self) -> Vec<String> {
            self.calls
                .borrow()
                .last()
                .map(|(_, args)| args.clone())
                .unwrap_or_default()
        }
    }

    impl Runner for Fake {
        fn run(&self, program: &Path, args: &[String]) -> Result<CommandOutput, String> {
            self.calls
                .borrow_mut()
                .push((program.to_path_buf(), args.to_vec()));
            self.output.clone()
        }
    }

    const DOCTOR_JSON: &str = r#"{
        "schema_version": 1,
        "generated_at_ms": 1765500000000,
        "platform": "windows",
        "elevated": true,
        "overall": "WARN",
        "passed": 5,
        "warned": 2,
        "failed": 0,
        "checks": [
            {"id": "kernel-port", "title": "커널 필터 포트", "status": "WARN", "detail": "드라이버 미로드", "remediation": "MSI를 설치하십시오"},
            {"id": "etw", "title": "ETW", "status": "PASS", "detail": "승격"}
        ]
    }"#;

    #[test]
    fn the_doctor_command_is_exactly_what_the_user_would_type() {
        assert_eq!(
            doctor_args(false),
            vec!["--doctor", "--json", "--no-repair"]
        );
        assert_eq!(doctor_args(true), vec!["--doctor", "--json"]);
    }

    #[test]
    fn a_doctor_run_becomes_a_view_model() {
        let fake = Fake::ok(DOCTOR_JSON);
        let view = run_doctor(&fake, Path::new("blackwall-svc.exe"), false);
        assert_eq!(fake.last_args(), doctor_args(false));
        assert!(view.loaded);
        assert_eq!(view.overall, "WARN");
        assert_eq!(view.checks.len(), 2);
        assert_eq!(view.passed, 5);
        assert_eq!(view.warned, 2);
    }

    #[test]
    fn a_failing_doctor_run_keeps_the_reason_visible() {
        let fake = Fake::failing("access denied", 1);
        let view = run_doctor(&fake, Path::new("blackwall-svc.exe"), true);
        assert!(!view.loaded);
        let error = view.error.clone().unwrap_or_default();
        assert!(error.contains("access denied"), "{error}");
    }

    #[test]
    fn a_broken_json_document_is_reported_not_swallowed() {
        let fake = Fake::ok("this is not json");
        let error = doctor_json(&fake, Path::new("svc"), false).expect_err("bad json");
        assert!(error.contains("doctor JSON"), "{error}");
    }

    #[test]
    fn the_recover_command_carries_the_selection_and_the_output_dir() {
        let fake = Fake::ok(
            r#"{"schema_version":1,"incident_dir":"C:\\q","scan_dir":"C:\\q","dry_run":true,
                "key_candidates":1,"files_scanned":1,"verified":1,"probable":0,"unmatched":0,
                "written":0,"files":[],"warnings":[]}"#,
        );
        let request = RecoverRequestModel {
            incident_dir: PathBuf::from(r"C:\ProgramData\BlackWall\Quarantine\inc_1"),
            scan_dir: Some(PathBuf::from(r"C:\Users\me\Documents")),
            dry_run: true,
            output_dir: Some(PathBuf::from(
                r"C:\Users\me\AppData\Local\BlackWall\Recovered\inc_1",
            )),
            only: vec![PathBuf::from(r"C:\Users\me\Documents\a.docx.locked")],
            resume: false,
        };
        let view = run_recover(&fake, Path::new("blackwall-svc.exe"), &request);
        let args = fake.last_args();
        assert_eq!(args[0], "--recover");
        assert!(args.contains(&"--json".to_string()));
        assert!(args.contains(&"--dry-run".to_string()));
        assert!(args
            .windows(2)
            .any(|pair| pair[0] == "--recover-only" && pair[1].ends_with("a.docx.locked")));
        assert!(args
            .windows(2)
            .any(|pair| pair[0] == "--recover-scan" && pair[1].ends_with("Documents")));
        assert!(view.loaded);
    }

    #[test]
    fn the_program_resolution_prefers_a_sibling_then_program_files() {
        let root = std::env::temp_dir().join(format!(
            "bw_svc_program_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let exe_dir = root.join("bin");
        let program_files = root.join("ProgramFiles");
        let installed_dir = program_files.join("BlackWall");
        std::fs::create_dir_all(&exe_dir).expect("exe dir");
        std::fs::create_dir_all(&installed_dir).expect("program files");

        // Nothing anywhere: the bare name, so the child fails loudly.
        assert_eq!(
            svc_program_from(Some(&exe_dir), Some(&program_files)),
            exe_dir.join(svc_exe_name())
        );

        // Installed copy only.
        let installed = installed_dir.join(svc_exe_name());
        std::fs::write(&installed, b"x").expect("write");
        assert_eq!(
            svc_program_from(Some(&exe_dir), Some(&program_files)),
            installed
        );

        // A development build next to the tray wins over the installed copy.
        let sibling = exe_dir.join(svc_exe_name());
        std::fs::write(&sibling, b"x").expect("write");
        assert_eq!(
            svc_program_from(Some(&exe_dir), Some(&program_files)),
            sibling
        );
        assert_eq!(
            svc_program_from(None, Some(&program_files)),
            installed_dir.join(svc_exe_name())
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_real_runner_reports_a_missing_binary_instead_of_panicking() {
        let missing = std::env::temp_dir().join("bw_svc_that_does_not_exist_0919");
        let error = ProcessRunner
            .run(&missing, &["--doctor".to_string()])
            .expect_err("missing binary");
        assert!(error.contains("bw_svc_that_does_not_exist_0919"), "{error}");
    }

    #[test]
    fn a_run_that_hits_the_deadline_says_so() {
        let output = CommandOutput {
            code: -1,
            stdout: String::new(),
            stderr: String::new(),
            timed_out: true,
        };
        let message = output.describe_failure();
        assert!(message.contains("did not finish"), "{message}");
        assert!(message.contains(&deadline_secs().to_string()), "{message}");

        let normal = CommandOutput {
            code: 4,
            stdout: String::new(),
            stderr: "nothing recoverable".to_string(),
            timed_out: false,
        };
        assert!(normal.describe_failure().contains("nothing recoverable"));
        let silent = CommandOutput {
            code: 9,
            stdout: String::new(),
            stderr: String::new(),
            timed_out: false,
        };
        assert!(silent.describe_failure().contains("exited 9"));
        assert_eq!(deadline_secs(), DEFAULT_DEADLINE_SECS, "no override is set");
    }
}
