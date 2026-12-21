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
use crate::elevate::{self, ElevatedAnswer, ElevationOutcome};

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

/// Executable name of the tray itself (the elevated child of a control action).
pub const fn tray_exe_name() -> &'static str {
    if cfg!(windows) {
        "blackwall-tray.exe"
    } else {
        "blackwall-tray"
    }
}

/// Resolved path of the running tray binary.
///
/// A control action from a standard user elevates **this** executable as a headless
/// `blackwall-tray --action … --out <file>` child (issue #36), so the elevated child is the same
/// build that runs in the notification area.
pub fn tray_program() -> PathBuf {
    std::env::current_exe()
        .map(|exe| {
            // Tests and development builds name the test binary; the tray's own sibling is the
            // real one, so prefer a sibling with the tray's name when one exists.
            if let Some(dir) = exe.parent() {
                let sibling = dir.join(tray_exe_name());
                if sibling.is_file() {
                    return sibling;
                }
            }
            exe
        })
        .unwrap_or_else(|_| PathBuf::from(tray_exe_name()))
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
    /// `true` when the run was stopped because the user asked it to.
    pub cancelled: bool,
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
        if self.cancelled {
            return "stopped on request — the finished files are kept and `--resume` continues"
                .to_string();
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

/// How long a stop request waits for the batch to reach a file boundary before the child is
/// killed.
///
/// The batch checks the stop file between files, and one file can legitimately take a while
/// (a 500 MB document on a slow disk, an antivirus holding the handle). Waiting is the good
/// outcome: the checkpoint stays consistent and the child writes its own document. The kill
/// is only for a child that will never reach a boundary, so the grace is generous.
pub const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(20);

#[derive(Debug)]
struct RunGuardInner {
    stop_file: std::sync::Mutex<Option<PathBuf>>,
    cancelled: std::sync::atomic::AtomicBool,
    grace: std::time::Duration,
}

/// "Stop this run" shared between the window thread and the worker that waits on the child.
///
/// Two mechanisms, in this order, because the first one is the one that keeps the user's
/// files safe:
///
/// 1. the **stop file** the child polls between files (`--stop-file`) — an ordinary end of
///    the batch, with its checkpoint on disk;
/// 2. if no boundary is reached within [`STOP_GRACE`], `Child::kill` — the batch is dead but
///    still resumable, because the checkpoint is written per finished file.
#[derive(Debug, Clone)]
pub struct RunGuard {
    inner: std::sync::Arc<RunGuardInner>,
}

impl Default for RunGuard {
    fn default() -> Self {
        Self::with_grace(STOP_GRACE)
    }
}

impl RunGuard {
    /// A guard with the default grace period.
    pub fn new() -> Self {
        Self::default()
    }

    /// A guard with an explicit grace (tests use a few hundred milliseconds).
    pub fn with_grace(grace: std::time::Duration) -> Self {
        Self {
            inner: std::sync::Arc::new(RunGuardInner {
                stop_file: std::sync::Mutex::new(None),
                cancelled: std::sync::atomic::AtomicBool::new(false),
                grace,
            }),
        }
    }

    /// Asks the run to stop; `stop_file` is the path the child already watches.
    pub fn request_stop(&self, stop_file: Option<PathBuf>) {
        if let Some(path) = stop_file {
            if let Ok(mut slot) = self.inner.stop_file.lock() {
                *slot = Some(path);
            }
        }
        self.inner
            .cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// `true` once a stop was requested.
    pub fn is_cancelled(&self) -> bool {
        self.inner
            .cancelled
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The stop file, when the caller named one.
    pub fn stop_file(&self) -> Option<PathBuf> {
        self.inner
            .stop_file
            .lock()
            .ok()
            .and_then(|slot| slot.clone())
    }

    /// The grace period before the child is killed.
    pub fn grace(&self) -> std::time::Duration {
        self.inner.grace
    }
}

/// What the wait loop should do about a stop request on this tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopAction {
    /// Keep waiting; the batch has not been asked to stop.
    Wait,
    /// The stop was requested and the grace period has not run out: let the child finish the
    /// file it is on.
    WaitingForBoundary,
    /// The grace period is over: kill the child.
    Kill,
}

/// The stop policy of one wait loop, as a pure state machine (tested on both platforms).
#[derive(Debug, Default)]
pub struct StopWatch {
    requested_at: Option<std::time::Instant>,
    killed: bool,
}

impl StopWatch {
    /// Feeds one tick.
    pub fn tick(
        &mut self,
        cancelled: bool,
        now: std::time::Instant,
        grace: std::time::Duration,
    ) -> StopAction {
        if !cancelled {
            return StopAction::Wait;
        }
        let started = *self.requested_at.get_or_insert(now);
        if now.duration_since(started) < grace {
            return StopAction::WaitingForBoundary;
        }
        if self.killed {
            return StopAction::WaitingForBoundary;
        }
        self.killed = true;
        StopAction::Kill
    }

    /// `true` once [`StopAction::Kill`] was returned (the wait loop uses it to shorten the
    /// pipe drain; the tests assert it).
    #[allow(dead_code)]
    pub fn killed(&self) -> bool {
        self.killed
    }
}

/// Runs a program; the dashboard uses [`ProcessRunner`], the tests use a fake.
pub trait Runner {
    /// Runs `program` with `args` and waits for it.
    fn run(&self, program: &Path, args: &[String]) -> Result<CommandOutput, String>;

    /// Runs `program` with a stop request wired in.
    ///
    /// The default ignores the guard (a fake runner has nothing to kill); the real runner
    /// overrides it.
    fn run_controlled(
        &self,
        program: &Path,
        args: &[String],
        _guard: &RunGuard,
    ) -> Result<CommandOutput, String> {
        self.run(program, args)
    }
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
        self.run_guarded(program, args, &RunGuard::default())
    }

    fn run_controlled(
        &self,
        program: &Path,
        args: &[String],
        guard: &RunGuard,
    ) -> Result<CommandOutput, String> {
        self.run_guarded(program, args, guard)
    }
}

impl ProcessRunner {
    /// Runs a child and waits for it, honouring a stop request.
    ///
    /// The stop is two-stage (see [`RunGuard`]): the first stage writes the stop file the
    /// batch polls, so the child can finish its file, save the checkpoint and print its own
    /// document. Only a child that never reaches a boundary inside the grace period is
    /// killed — and even then the checkpoint makes the work resumable, which is exactly what
    /// the `--resume` contract promises.
    pub fn run_guarded(
        &self,
        program: &Path,
        args: &[String],
        guard: &RunGuard,
    ) -> Result<CommandOutput, String> {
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
        let out_reader = spawn_reader(stdout);
        let err_reader = spawn_reader(stderr);

        let deadline = std::time::Duration::from_secs(deadline_secs());
        let started = std::time::Instant::now();
        let mut watch = StopWatch::default();
        let mut timed_out = false;
        let mut cancelled = false;
        // `true` only when *we* killed the child: a graceful stop still prints a document,
        // a killed one has nothing left to say, so its pipes get a much shorter drain.
        let mut killed = false;
        let code = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.code().unwrap_or(-1),
                Ok(None) => {}
                Err(err) => {
                    return Err(format!("{}: {err}", program.display()));
                }
            }
            match watch.tick(
                guard.is_cancelled(),
                std::time::Instant::now(),
                guard.grace(),
            ) {
                StopAction::Wait => {}
                StopAction::WaitingForBoundary => {
                    cancelled = true;
                    // The caller may have set the flag without writing the file (a kill-only
                    // request); make sure the child's own mechanism is armed either way.
                    if let Some(path) = guard.stop_file() {
                        if !path.exists() {
                            if let Some(parent) = path.parent() {
                                let _ = std::fs::create_dir_all(parent);
                            }
                            let _ = std::fs::write(&path, b"stop requested\n");
                        }
                    }
                }
                StopAction::Kill => {
                    cancelled = true;
                    killed = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break -1;
                }
            }
            // The deadline still applies: a stopped-and-killed run and a wedged run look the
            // same to the caller, and the `cancelled` flag says which one it was.
            if started.elapsed() >= deadline {
                timed_out = !cancelled;
                killed = true;
                let _ = child.kill();
                let _ = child.wait();
                break -1;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        };

        // One shared deadline: two sequential 5 s waits would make a cancel feel like a
        // 10 s freeze.
        let drain_grace = if killed {
            KILLED_DRAIN_GRACE
        } else {
            DRAIN_GRACE
        };
        let deadline = std::time::Instant::now() + drain_grace;
        Ok(CommandOutput {
            code,
            stdout: drain(out_reader, deadline),
            stderr: drain(err_reader, deadline),
            timed_out,
            cancelled,
        })
    }
}

/// How long the pipes get to close after the child is gone.
///
/// A killed child can leave a *grandchild* holding its inherited handles (`sh -c 'sleep 30'`
/// is the classic case), and a blocking `join` would then wait for that grandchild — turning
/// a 200 ms cancel into a 30 second one. After this grace the output is whatever arrived;
/// for a killed run there is no document to lose anyway.
const DRAIN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a *killed* child's pipes get. There is no document to wait for, and a grandchild
/// can hold the handles for minutes.
const KILLED_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_millis(300);

/// Reads one of the child's pipes on its own thread.
fn spawn_reader(
    source: Option<impl std::io::Read + Send + 'static>,
) -> std::sync::mpsc::Receiver<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read_all(source));
    });
    rx
}

/// Collects a reader's output, never waiting past `deadline`.
fn drain(reader: std::sync::mpsc::Receiver<String>, deadline: std::time::Instant) -> String {
    let left = deadline.saturating_duration_since(std::time::Instant::now());
    reader.recv_timeout(left).unwrap_or_default()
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

/// Arguments for one `--support-bundle` run.
///
/// The bundle command takes the **parent** folder and creates `blackwall-support-<stamp>`
/// inside it, so two exports on the same day never overwrite each other.
pub fn support_bundle_args(dir: &Path) -> Vec<String> {
    vec![
        "--support-bundle".to_string(),
        dir.display().to_string(),
        "--json".to_string(),
    ]
}

/// Runs `--support-bundle` and returns its report document.
pub fn support_bundle_json(
    runner: &dyn Runner,
    program: &Path,
    dir: &Path,
) -> Result<Value, String> {
    let output = runner.run(program, &support_bundle_args(dir))?;
    parse_json(&output, "support-bundle")
}

/// What one `--support-bundle` run produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleOutcome {
    /// Folder the bundle was created in.
    pub directory: String,
    /// Secret fields the service replaced (never the values themselves).
    pub redacted: u64,
}

/// Runs `--support-bundle` and returns where the bundle went.
pub fn run_support_bundle(
    runner: &dyn Runner,
    program: &Path,
    dir: &Path,
) -> Result<BundleOutcome, String> {
    let document = support_bundle_json(runner, program, dir)?;
    let directory = document
        .get("directory")
        .and_then(Value::as_str)
        .filter(|directory| !directory.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "support-bundle JSON: the report names no directory".to_string())?;
    Ok(BundleOutcome {
        directory,
        redacted: document
            .get("redacted")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    })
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

/// Runs the recovery assistant with a stop request wired in.
///
/// Same command, same parser as [`recover_json`]; the only difference is that a stop request
/// can end the wait (gracefully first, by killing the child last).
pub fn recover_json_controlled(
    runner: &dyn Runner,
    program: &Path,
    request: &RecoverRequestModel,
    guard: &RunGuard,
) -> Result<Value, String> {
    let output = runner.run_controlled(program, &request.args(), guard)?;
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

/// What one doctor run produced.
///
/// Three outcomes, not two, because "no document" is not always "broken": a user who
/// declines the UAC prompt (or whose repair is still running after the wait) gets a notice,
/// and the tab must keep showing the last real report behind it instead of a red failure
/// (hardening wave 13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorOutcome {
    /// A complete document.
    Document(Value),
    /// Nothing was measured, and nothing is wrong — the run was declined or is still going.
    Notice(String),
    /// The run failed and the reason is for the user.
    Failed(String),
}

/// Launches an elevated child; the real one is the shell, the tests use a fake.
pub trait ElevatedLauncher {
    /// Runs `program` with `args` under a raised token, bounded by `wait`.
    fn launch(
        &self,
        program: &Path,
        args: &[String],
        wait: std::time::Duration,
    ) -> ElevationOutcome;
}

/// The real launcher: `ShellExecuteExW` with the `runas` verb.
#[derive(Debug, Default, Clone, Copy)]
pub struct ShellLauncher;

impl ElevatedLauncher for ShellLauncher {
    fn launch(
        &self,
        program: &Path,
        args: &[String],
        wait: std::time::Duration,
    ) -> ElevationOutcome {
        elevate::run_elevated(program, args, wait)
    }
}

/// Runs `--doctor` the way the user's token and the requested pass allow.
///
/// * rescan, or an already-elevated tray → an ordinary child, stdout is the document;
/// * repair from a standard user → `ShellExecuteExW runas` and the `--out` file.
///
/// The decision is [`elevate::plan`], which is pure and tested; this function only performs
/// it, and folds every way it can end (document, declined, still running, failed).
pub fn doctor_outcome(
    runner: &dyn Runner,
    launcher: &dyn ElevatedLauncher,
    program: &Path,
    repair: bool,
    already_elevated: bool,
    out_dir: &Path,
    stamp: u64,
) -> DoctorOutcome {
    let launch = elevate::plan(repair, already_elevated, out_dir, stamp, std::process::id());
    match &launch {
        elevate::Launch::Direct { args } => match runner.run(program, args) {
            Ok(output) => match parse_json(&output, "doctor") {
                Ok(document) => DoctorOutcome::Document(document),
                Err(err) => DoctorOutcome::Failed(err),
            },
            Err(err) => DoctorOutcome::Failed(err),
        },
        elevate::Launch::Elevated { out_path, args } => {
            let outcome = launcher.launch(program, args, elevate::timeout());
            match elevate::finish(out_path, outcome) {
                ElevatedAnswer::Document(text) => match elevate::parse_document(&text) {
                    Ok(document) => DoctorOutcome::Document(document),
                    Err(err) => DoctorOutcome::Failed(err),
                },
                ElevatedAnswer::Declined => {
                    DoctorOutcome::Notice(elevate::DECLINED_NOTICE.to_string())
                }
                ElevatedAnswer::StillRunning(message) => DoctorOutcome::Notice(message),
                ElevatedAnswer::Failed(error) => DoctorOutcome::Failed(error),
            }
        }
    }
}

/// Builds a view from a doctor document that an earlier (elevated) run left on disk
/// (`--doctor-from-out <PATH>`).
///
/// Same guard as the live path: the file is read through [`elevate::read_out`] — no links, a
/// size cap — so a support engineer can look at what the elevated run reported without the
/// tray having to run again.
pub fn run_doctor_from_out(path: &Path) -> DoctorView {
    match elevate::read_out(path).and_then(|text| elevate::parse_document(&text)) {
        Ok(document) => DoctorView::from_document(&document, String::new()),
        Err(err) => DoctorView::failed(err),
    }
}

/// How one `[허용 목록에서 제거]` run ended (hardening wave 14).
///
/// Four answers, not two, because they need four different sentences on screen: the entry was
/// removed, it was never there, the file itself could not be read (nothing was changed), or
/// the user declined the UAC prompt (also nothing was changed, and not an error). `Failed` is
/// reserved for "the tray could not get an answer at all".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowlistOutcome {
    /// The decision was removed; `entries` is what the allowlist holds now.
    Removed {
        /// Digest of the file that was approved, when the entry carried one.
        removed_sha256: Option<String>,
        /// Entries left in the file.
        entries: u64,
    },
    /// The path had no decision (pressing the button twice is safe).
    NotListed {
        /// Entries left in the file.
        entries: u64,
    },
    /// There is no allowlist file at all, so there was nothing to remove.
    NoFile,
    /// The allowlist exists but could not be read: nothing was written.
    Damaged(String),
    /// The user declined the UAC prompt: nothing changed.
    Declined,
    /// The elevated run was still going when the bounded wait ran out.
    StillRunning(String),
    /// The removal could not be attempted or answered.
    Failed(String),
}

impl AllowlistOutcome {
    /// The one line the tray shows for this outcome.
    ///
    /// Written as an instruction, not as a status code: the user pressed a button during an
    /// incident and needs to know what is true now.
    pub fn message(&self, image: &str) -> String {
        let name = crate::model::image_name(image);
        match self {
            AllowlistOutcome::Removed { entries, .. } => format!(
                "허용 목록에서 제거했습니다: {name} — 이제 이 경로의 프로그램은 다시 차단 대상입니다 \
                 (정상 프로그램이었다면 [오탐: 재개]로 지금 실행 중인 파일을 승인할 수 있습니다. \
                 허용 목록 {entries}건)"
            ),
            AllowlistOutcome::NotListed { entries } => format!(
                "허용 목록에 이 경로의 결정이 없었습니다: {name} (파일은 그대로, 허용 목록 {entries}건)"
            ),
            AllowlistOutcome::NoFile => format!(
                "허용 목록 파일이 없어 제거할 결정이 없었습니다: {name}"
            ),
            AllowlistOutcome::Damaged(reason) => format!(
                "허용 목록 파일을 읽을 수 없어 아무것도 바꾸지 않았습니다: {reason} — \
                 관리자 명령 창에서 `blackwall-svc --doctor --repair`로 손상된 목록을 따로 \
                 보관하고 새 목록을 시작할 수 있습니다."
            ),
            AllowlistOutcome::Declined => elevate::ALLOWLIST_DECLINED_NOTICE.to_string(),
            AllowlistOutcome::StillRunning(message) => message.clone(),
            AllowlistOutcome::Failed(error) => {
                format!("허용 목록에서 제거하지 못했습니다: {error}")
            }
        }
    }

    /// `true` when the allowlist changed.
    pub fn removed(&self) -> bool {
        matches!(self, AllowlistOutcome::Removed { .. })
    }

    /// `true` when the run failed loudly (the tray paints it red).
    pub fn is_failure(&self) -> bool {
        matches!(
            self,
            AllowlistOutcome::Failed(_) | AllowlistOutcome::Damaged(_)
        )
    }
}

/// Runs `--allowlist-remove` the way the user's token and the requested pass allow.
///
/// The decision is [`elevate::allowlist_plan`], which is pure and tested; this function only
/// performs it and folds every way it can end. Both paths answer through the same `--out`
/// document (read back with the link and size guard of [`elevate::read_out`]), because the
/// elevated child has no pipe to its parent.
pub fn allowlist_outcome(
    runner: &dyn Runner,
    launcher: &dyn ElevatedLauncher,
    program: &Path,
    image: &str,
    already_elevated: bool,
    out_dir: &Path,
    stamp: u64,
) -> AllowlistOutcome {
    let out_path = elevate::allowlist_out_path(out_dir, stamp, std::process::id());
    let launch =
        elevate::allowlist_plan(already_elevated, out_dir, stamp, std::process::id(), image);
    let text = match &launch {
        elevate::Launch::Direct { args } => match runner.run(program, args) {
            Ok(output) => {
                let read = elevate::read_out(&out_path);
                // The path is the tray's own (`allowlist_plan` built it under
                // `%LOCALAPPDATA%\BlackWall\temp`), so the report is removed once read —
                // exactly what the elevated branch's `finish` does. A stale document must
                // never be read as a later answer.
                let _ = std::fs::remove_file(&out_path);
                match read {
                    Ok(text) => text,
                    Err(err) => {
                        // The child exited but said nothing: its own stderr is the only answer,
                        // and its exit code says which failure it was.
                        return if output.code == 0 {
                            AllowlistOutcome::Failed(format!(
                                "blackwall-svc exited 0 without writing its report ({err})"
                            ))
                        } else {
                            AllowlistOutcome::Failed(output.describe_failure())
                        };
                    }
                }
            }
            Err(err) => return AllowlistOutcome::Failed(err),
        },
        elevate::Launch::Elevated { out_path, args } => {
            let outcome = launcher.launch(program, args, elevate::timeout());
            match elevate::finish(out_path, outcome) {
                elevate::ElevatedAnswer::Document(text) => text,
                elevate::ElevatedAnswer::Declined => return AllowlistOutcome::Declined,
                elevate::ElevatedAnswer::StillRunning(message) => {
                    return AllowlistOutcome::StillRunning(message)
                }
                elevate::ElevatedAnswer::Failed(error) => return AllowlistOutcome::Failed(error),
            }
        }
    };
    parse_allowlist_outcome(&text)
}

/// Turns the service's removal document into an [`AllowlistOutcome`].
///
/// The document is the service's own schema (`status` = `removed` / `not_listed` / `no_file` /
/// `unreadable`), so the tray never guesses: a status it does not know is a failure that says
/// so, not a cheerful "done".
pub fn parse_allowlist_outcome(text: &str) -> AllowlistOutcome {
    let document: Value = match serde_json::from_str(text.trim()) {
        Ok(document) => document,
        Err(err) => {
            return AllowlistOutcome::Failed(format!(
                "allowlist-remove JSON: {err} ({})",
                text.trim().chars().take(160).collect::<String>()
            ))
        }
    };
    let status = document
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let entries = document.get("entries").and_then(Value::as_u64).unwrap_or(0);
    match status {
        "removed" => AllowlistOutcome::Removed {
            removed_sha256: document
                .get("removed_sha256")
                .and_then(Value::as_str)
                .map(str::to_string),
            entries,
        },
        "not_listed" => AllowlistOutcome::NotListed { entries },
        "no_file" => AllowlistOutcome::NoFile,
        "unreadable" => AllowlistOutcome::Damaged(
            document
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("the allowlist file could not be read")
                .to_string(),
        ),
        other => AllowlistOutcome::Failed(format!(
            "the service answered with an unknown allowlist status ({other:?})"
        )),
    }
}

/// Runs one control action the way the caller's token and the requested action allow (issue
/// #36).
///
/// * **Already elevated**: the decision is [`elevate::action_plan`]'s `Direct` — send the action
///   over the IPC pipe in this process, exactly as before.
/// * **Standard user**: the service's `authz` refuses a control action from a standard token
///   with `elevation_required`, so the plan is `Elevated`: run `blackwall-tray --action … --out
///   <file>` through `ShellExecuteExW runas`, then read the report back with the same link and
///   size guard as every other elevated run.
///
/// Every ending is an [`elevate::ActionOutcome`] sentence for the user: a declined UAC prompt
/// is a notice, a wait that ran out says the child may still be running.
pub fn action_outcome(
    launcher: &dyn ElevatedLauncher,
    program: &Path,
    action: &blackwall_core::ipc::UserAction,
    already_elevated: bool,
    out_dir: &Path,
    stamp: u64,
) -> elevate::ActionOutcome {
    let launch = elevate::action_plan(action, already_elevated, out_dir, stamp, std::process::id());
    if !launch.needs_elevation() {
        return match crate::send(action) {
            Ok(crate::pipe_client::ActionReply::Confirmed(result)) => {
                if result.accepted {
                    elevate::ActionOutcome::Accepted {
                        action: result.action,
                        pid: result.pid,
                        detail: result.detail,
                    }
                } else {
                    elevate::ActionOutcome::Refused {
                        action: result.action,
                        detail: result.detail,
                    }
                }
            }
            Ok(crate::pipe_client::ActionReply::Unconfirmed(status)) => {
                elevate::ActionOutcome::Failed(format!(
                    "{}: 서비스 응답 확인 불가 (동결 프로세스 {}건)",
                    action.name(),
                    status.frozen_processes.len()
                ))
            }
            Err(err) => elevate::ActionOutcome::Failed(format!("{}: {err}", action.name())),
        };
    }
    let args = launch.args();
    let out_path = launch
        .out_path()
        .expect("an elevated action launch always has an --out file");
    let outcome = launcher.launch(program, args, elevate::timeout());
    let text = match elevate::finish(out_path, outcome) {
        elevate::ElevatedAnswer::Document(text) => text,
        elevate::ElevatedAnswer::Declined => return elevate::ActionOutcome::Declined,
        elevate::ElevatedAnswer::StillRunning(_) => {
            return elevate::ActionOutcome::StillRunning(
                elevate::ACTION_STILL_RUNNING_NOTICE.to_string(),
            )
        }
        elevate::ElevatedAnswer::Failed(error) => {
            return elevate::ActionOutcome::Failed(format!("{}: {error}", action.name()))
        }
    };
    elevate::parse_action_report(&text)
}

/// Runs the recovery assistant and builds the tab's view model.
pub fn run_recover(
    runner: &dyn Runner,
    program: &Path,
    request: &RecoverRequestModel,
) -> RecoverView {
    // The view starts from the request, not from its own defaults: `--print-recover
    // --on-conflict skip` builds the request outside any window, and a dump that then said
    // `on_conflict=rename` while `applied=skip` would be reporting two different policies for
    // one run.
    let view = RecoverView::new()
        .with_incident(&request.incident_dir.to_string_lossy())
        .with_on_conflict(request.on_conflict);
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
                    cancelled: false,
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
                    cancelled: false,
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
    fn the_support_bundle_command_is_exactly_what_the_user_would_type() {
        let args = support_bundle_args(Path::new(r"C:\Users\me\AppData\Local\BlackWall\support"));
        assert_eq!(
            args,
            vec![
                "--support-bundle",
                r"C:\Users\me\AppData\Local\BlackWall\support",
                "--json"
            ]
        );
    }

    #[test]
    fn a_support_bundle_run_reports_the_folder_it_created() {
        let fake = Fake::ok(
            r#"{"schema_version":1,"directory":"C:\\Users\\me\\AppData\\Local\\BlackWall\\support\\blackwall-support-20261213-093000","manifest":"…\\manifest.json","files":[],"redacted":0,"skipped_links":[],"missing":[],"warnings":[]}"#,
        );
        let outcome = run_support_bundle(
            &fake,
            Path::new("blackwall-svc.exe"),
            Path::new(r"C:\Users\me\AppData\Local\BlackWall\support"),
        )
        .expect("bundle");
        assert!(
            outcome
                .directory
                .ends_with("blackwall-support-20261213-093000"),
            "{outcome:?}"
        );
        assert_eq!(outcome.redacted, 0);
        assert_eq!(
            fake.last_args(),
            support_bundle_args(Path::new(r"C:\Users\me\AppData\Local\BlackWall\support"))
        );
    }

    #[test]
    fn a_support_bundle_without_a_directory_is_an_error_not_a_guess() {
        let fake = Fake::ok(r#"{"schema_version":1,"status":"failed","error":"denied"}"#);
        let error = run_support_bundle(&fake, Path::new("svc"), Path::new("out"))
            .expect_err("no directory");
        assert!(error.contains("names no directory"), "{error}");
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
            // A dry run never watches a stop file; an apply pass does (see the wizard).
            stop_file: None,
            on_conflict: blackwall_core::recover::ConflictPolicy::Rename,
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
        assert_eq!(
            view.on_conflict,
            blackwall_core::recover::ConflictPolicy::Rename,
            "the view starts from the request's policy"
        );
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 13: the repair that has to ask UAC
    // -----------------------------------------------------------------------------------

    /// A launcher that records its call and (optionally) writes the `--out` document.
    struct FakeLauncher {
        outcome: ElevationOutcome,
        document: Option<&'static str>,
        calls: RefCell<Vec<(PathBuf, Vec<String>)>>,
    }

    impl FakeLauncher {
        fn new(outcome: ElevationOutcome) -> Self {
            Self {
                outcome,
                document: None,
                calls: RefCell::new(Vec::new()),
            }
        }

        fn writing(mut self, document: &'static str) -> Self {
            self.document = Some(document);
            self
        }

        fn called(&self) -> bool {
            !self.calls.borrow().is_empty()
        }
    }

    impl ElevatedLauncher for FakeLauncher {
        fn launch(
            &self,
            program: &Path,
            args: &[String],
            _wait: std::time::Duration,
        ) -> ElevationOutcome {
            self.calls
                .borrow_mut()
                .push((program.to_path_buf(), args.to_vec()));
            if let Some(document) = self.document {
                if let Some(index) = args.iter().position(|arg| arg == "--out") {
                    if let Some(path) = args.get(index + 1) {
                        std::fs::create_dir_all(Path::new(path).parent().unwrap_or(Path::new(".")))
                            .ok();
                        std::fs::write(path, document).expect("write the out document");
                    }
                }
            }
            self.outcome.clone()
        }
    }

    #[test]
    fn a_rescan_never_launches_an_elevated_child() {
        let fake = Fake::ok(DOCTOR_JSON);
        let launcher = FakeLauncher::new(ElevationOutcome::Failed("must not run".to_string()));
        let outcome = doctor_outcome(
            &fake,
            &launcher,
            Path::new("blackwall-svc.exe"),
            false,
            false,
            &std::env::temp_dir(),
            1,
        );
        assert!(matches!(outcome, DoctorOutcome::Document(_)));
        assert!(
            !launcher.called(),
            "a read-only rescan must not ask for UAC"
        );
        assert_eq!(fake.last_args(), vec!["--doctor", "--no-repair", "--json"]);
    }

    #[test]
    fn an_elevated_tray_repairs_without_a_uac_prompt() {
        let fake = Fake::ok(DOCTOR_JSON);
        let launcher = FakeLauncher::new(ElevationOutcome::Failed("must not run".to_string()));
        let outcome = doctor_outcome(
            &fake,
            &launcher,
            Path::new("blackwall-svc.exe"),
            true,
            true,
            &std::env::temp_dir(),
            2,
        );
        assert!(matches!(outcome, DoctorOutcome::Document(_)));
        assert!(!launcher.called());
        assert_eq!(fake.last_args(), vec!["--doctor", "--repair", "--json"]);
    }

    #[test]
    fn a_standard_user_repair_goes_through_runas_and_reads_the_document_back() {
        let fake = Fake::ok("stdout must not be used");
        let launcher = FakeLauncher::new(ElevationOutcome::Finished {
            exit_code: 1,
            elapsed_ms: 1_200,
        })
        .writing(DOCTOR_JSON);
        let outcome = doctor_outcome(
            &fake,
            &launcher,
            Path::new("blackwall-svc.exe"),
            true,
            false,
            &std::env::temp_dir(),
            3,
        );
        match outcome {
            DoctorOutcome::Document(document) => assert_eq!(document["overall"], "WARN"),
            other => panic!("expected a document, got {other:?}"),
        }
        assert!(
            fake.calls.borrow().is_empty(),
            "the unelevated direct child is not started at all"
        );
        let calls = launcher.calls.borrow();
        assert_eq!(calls.len(), 1);
        let args = &calls[0].1;
        assert_eq!(args[0], "--doctor");
        assert_eq!(args[1], "--repair");
        assert!(args.contains(&"--json".to_string()));
        let out = args
            .iter()
            .position(|arg| arg == "--out")
            .map(|index| PathBuf::from(&args[index + 1]))
            .expect("--out is passed to the elevated child");
        assert!(
            !out.exists(),
            "the report is deleted after it is read: {}",
            out.display()
        );
    }

    #[test]
    fn a_declined_uac_prompt_is_a_notice_not_an_error() {
        let fake = Fake::ok(DOCTOR_JSON);
        let launcher = FakeLauncher::new(ElevationOutcome::Declined);
        let outcome = doctor_outcome(
            &fake,
            &launcher,
            Path::new("svc"),
            true,
            false,
            &std::env::temp_dir(),
            4,
        );
        match outcome {
            DoctorOutcome::Notice(notice) => {
                assert!(notice.contains("취소"), "{notice}");
            }
            other => panic!("expected a notice, got {other:?}"),
        }
    }

    #[test]
    fn a_timed_out_repair_with_a_report_is_an_answer_and_without_one_is_a_notice() {
        let fake = Fake::ok(DOCTOR_JSON);
        let late = FakeLauncher::new(ElevationOutcome::TimedOut { elapsed_ms: 5_000 })
            .writing(DOCTOR_JSON);
        let outcome = doctor_outcome(
            &fake,
            &late,
            Path::new("svc"),
            true,
            false,
            &std::env::temp_dir(),
            5,
        );
        assert!(matches!(outcome, DoctorOutcome::Document(_)));

        let silent = FakeLauncher::new(ElevationOutcome::TimedOut { elapsed_ms: 5_000 });
        let outcome = doctor_outcome(
            &fake,
            &silent,
            Path::new("svc"),
            true,
            false,
            &std::env::temp_dir(),
            6,
        );
        match outcome {
            DoctorOutcome::Notice(notice) => assert!(notice.contains("계속 진행"), "{notice}"),
            other => panic!("expected a notice, got {other:?}"),
        }
    }

    #[test]
    fn a_launch_that_never_started_is_a_failure() {
        let fake = Fake::ok(DOCTOR_JSON);
        let launcher = FakeLauncher::new(ElevationOutcome::Failed(
            "ShellExecuteExW runas failed: access is denied".to_string(),
        ));
        let outcome = doctor_outcome(
            &fake,
            &launcher,
            Path::new("svc"),
            true,
            false,
            &std::env::temp_dir(),
            7,
        );
        match outcome {
            DoctorOutcome::Failed(error) => assert!(error.contains("runas failed"), "{error}"),
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    #[test]
    fn an_elevated_report_read_back_from_disk_is_the_same_view_model() {
        let dir = std::env::temp_dir().join(format!(
            "bw_tray_from_out_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("doctor-elevated.json");
        std::fs::write(&path, DOCTOR_JSON).expect("write");

        let view = run_doctor_from_out(&path);
        assert!(view.loaded);
        assert!(
            view.elevated,
            "the document says the run was elevated (it is the service's own field, not the tray's guess)"
        );
        assert_eq!(view.overall, "WARN");
        assert_eq!(view.checks.len(), 2);
        assert!(
            path.exists(),
            "reading a file the user named does not delete it (only the live repair discards its own temp file)"
        );

        // A missing file is a failure with a reason, not a panic.
        let gone = dir.join("no-such-report.json");
        let missing = run_doctor_from_out(&gone);
        assert!(!missing.loaded);
        assert!(missing
            .error
            .unwrap_or_default()
            .contains("no-such-report.json"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_headless_run_reports_the_policy_it_was_started_with() {
        // `--print-recover --on-conflict skip` builds the request outside any window. The view
        // must carry that policy into the dump; before this, the run said `on_conflict=rename`
        // (the view's default) next to `applied=skip` (the service's echo) — two different
        // policies reported for one run.
        let fake = Fake::ok(
            r#"{"schema_version":1,"incident_dir":"C:\\q","scan_dir":"C:\\q","dry_run":true,
                "on_conflict":"skip","key_candidates":0,"files_scanned":0,"verified":0,
                "probable":0,"unmatched":0,"written":0,"files":[],"warnings":[]}"#,
        );
        let request = RecoverRequestModel {
            incident_dir: PathBuf::from(r"C:\q"),
            scan_dir: None,
            dry_run: true,
            output_dir: None,
            only: Vec::new(),
            resume: true,
            stop_file: None,
            on_conflict: blackwall_core::recover::ConflictPolicy::Skip,
        };
        let view = run_recover(&fake, Path::new("blackwall-svc.exe"), &request);
        assert_eq!(
            view.on_conflict,
            blackwall_core::recover::ConflictPolicy::Skip
        );
        assert_eq!(view.applied_policy.as_deref(), Some("skip"));
        let printed = view.render_text();
        assert!(printed.contains("on_conflict=skip"), "{printed}");
        assert!(printed.contains("applied=skip"), "{printed}");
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
            cancelled: false,
        };
        let message = output.describe_failure();
        assert!(message.contains("did not finish"), "{message}");
        assert!(message.contains(&deadline_secs().to_string()), "{message}");

        let normal = CommandOutput {
            code: 4,
            stdout: String::new(),
            stderr: "nothing recoverable".to_string(),
            timed_out: false,
            cancelled: false,
        };
        assert!(normal.describe_failure().contains("nothing recoverable"));
        let silent = CommandOutput {
            code: 9,
            stdout: String::new(),
            stderr: String::new(),
            timed_out: false,
            cancelled: false,
        };
        assert!(silent.describe_failure().contains("exited 9"));
        assert_eq!(deadline_secs(), DEFAULT_DEADLINE_SECS, "no override is set");
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 4: stopping a run without losing it
    // -----------------------------------------------------------------------------------

    #[test]
    fn a_stop_request_waits_for_a_boundary_before_it_kills_anything() {
        let grace = std::time::Duration::from_millis(500);
        let mut watch = StopWatch::default();
        let t0 = std::time::Instant::now();

        // Nothing asked: the batch keeps running however long it takes.
        assert_eq!(watch.tick(false, t0, grace), StopAction::Wait);
        assert_eq!(
            watch.tick(false, t0 + std::time::Duration::from_secs(60), grace),
            StopAction::Wait
        );

        // Asked to stop: the first tick only starts the clock, it does not kill.
        assert_eq!(watch.tick(true, t0, grace), StopAction::WaitingForBoundary);
        assert_eq!(
            watch.tick(true, t0 + std::time::Duration::from_millis(400), grace),
            StopAction::WaitingForBoundary,
            "still inside the grace period"
        );
        assert_eq!(
            watch.tick(true, t0 + std::time::Duration::from_millis(600), grace),
            StopAction::Kill
        );
        assert!(watch.killed());
        // A kill is asked for exactly once: the wait loop breaks on it.
        assert_eq!(
            watch.tick(true, t0 + std::time::Duration::from_millis(900), grace),
            StopAction::WaitingForBoundary
        );
    }

    #[test]
    fn a_guard_carries_the_stop_file_and_the_cancel_flag() {
        let guard = RunGuard::with_grace(std::time::Duration::from_millis(10));
        assert!(!guard.is_cancelled());
        assert!(guard.stop_file().is_none());

        guard.request_stop(Some(PathBuf::from(r"C:\out\recover_stop.flag")));
        assert!(guard.is_cancelled());
        assert_eq!(
            guard.stop_file(),
            Some(PathBuf::from(r"C:\out\recover_stop.flag"))
        );

        // A clone is the same guard: the window and the worker share one decision.
        let clone = guard.clone();
        assert!(clone.is_cancelled());
        // A flag-only stop (no file) is still a stop.
        let flag_only = RunGuard::new();
        flag_only.request_stop(None);
        assert!(flag_only.is_cancelled());
        assert!(flag_only.stop_file().is_none());
        assert_eq!(RunGuard::new().grace(), STOP_GRACE);
    }

    #[test]
    fn a_cancelled_run_says_the_work_can_be_resumed() {
        let output = CommandOutput {
            code: -1,
            stdout: String::new(),
            stderr: String::new(),
            timed_out: false,
            cancelled: true,
        };
        let message = output.describe_failure();
        assert!(message.contains("stopped on request"), "{message}");
        assert!(message.contains("--resume"), "{message}");
    }

    /// The real child, killed on the second stage.
    ///
    /// `sh -c 'sleep 30'` never looks at the stop file, which is exactly the "wedged child"
    /// the grace period exists for. The whole point is that the wait loop returns in about
    /// the grace period instead of in 30 seconds (or never).
    #[cfg(unix)]
    #[test]
    fn a_guarded_run_kills_a_child_that_never_reaches_a_boundary() {
        let guard = RunGuard::with_grace(std::time::Duration::from_millis(150));
        let requester = guard.clone();
        let started = std::time::Instant::now();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            requester.request_stop(None);
        });

        let output = ProcessRunner
            .run_guarded(
                Path::new("/bin/sh"),
                &["-c".to_string(), "sleep 30".to_string()],
                &guard,
            )
            .expect("the child starts");
        assert!(output.cancelled, "{output:?}");
        assert!(!output.timed_out, "a stop is not a timeout: {output:?}");
        assert_eq!(output.code, -1);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the grace period ended the wait (took {:?})",
            started.elapsed()
        );
    }

    /// The first stage: a child that watches a file stops by itself when it appears.
    ///
    /// This is the shape of the contract the service implements with `--stop-file`; the test
    /// proves the tray writes a file the child can see and does *not* kill it.
    #[cfg(unix)]
    #[test]
    fn a_guarded_run_writes_the_stop_file_and_lets_a_watching_child_exit() {
        let dir = std::env::temp_dir().join(format!(
            "bw_tray_stopfile_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let flag = dir.join("recover_stop.flag");

        // A child that polls the file exactly like `--recover --stop-file` does.
        let script = format!(
            "for i in $(seq 1 60); do if [ -f '{flag}' ]; then echo stopped; exit 0; fi; sleep 0.05; done; echo timeout",
            flag = flag.display()
        );
        let guard = RunGuard::with_grace(std::time::Duration::from_secs(5));
        guard.request_stop(Some(flag.clone()));
        let output = ProcessRunner
            .run_guarded(Path::new("/bin/sh"), &["-c".to_string(), script], &guard)
            .expect("child");
        assert!(output.cancelled);
        assert!(!output.timed_out);
        assert_eq!(output.code, 0, "the child exited by itself: {output:?}");
        assert!(output.stdout.contains("stopped"), "{output:?}");
        assert!(flag.is_file(), "the guard created the file for the child");
        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 14: the `[허용 목록에서 제거]` answer
    // -----------------------------------------------------------------------------------

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_tray_allow_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    #[test]
    fn every_removal_status_becomes_the_right_sentence() {
        let removed = parse_allowlist_outcome(
            r#"{"status":"removed","listed":true,"removed":true,"entries":2,"removed_sha256":"ab12"}"#,
        );
        assert_eq!(
            removed,
            AllowlistOutcome::Removed {
                removed_sha256: Some("ab12".to_string()),
                entries: 2
            }
        );
        assert!(removed.removed());
        assert!(!removed.is_failure());
        let message = removed.message(r"C:\Apps\agent.exe");
        assert!(
            message.contains("agent.exe") && message.contains("차단 대상"),
            "{message}"
        );
        assert!(message.contains("허용 목록 2건"), "{message}");

        let not_listed =
            parse_allowlist_outcome(r#"{"status":"not_listed","listed":false,"entries":3}"#);
        assert_eq!(not_listed, AllowlistOutcome::NotListed { entries: 3 });
        assert!(!not_listed.removed());
        assert!(not_listed
            .message("C:\\Apps\\agent.exe")
            .contains("결정이 없었습니다"));

        assert_eq!(
            parse_allowlist_outcome(r#"{"status":"no_file","entries":0}"#),
            AllowlistOutcome::NoFile
        );

        let damaged = parse_allowlist_outcome(
            r#"{"status":"unreadable","removed":false,"error":"the file is not JSON"}"#,
        );
        assert_eq!(
            damaged,
            AllowlistOutcome::Damaged("the file is not JSON".to_string())
        );
        assert!(
            damaged.is_failure(),
            "a damaged file must not look like a success"
        );
        assert!(damaged
            .message("C:\\Apps\\agent.exe")
            .contains("아무것도 바꾸지 않았습니다"));
    }

    #[test]
    fn an_unknown_or_unparsable_answer_is_a_failure_not_a_success() {
        // A future service that grows a new status must not make the button say "removed".
        let unknown = parse_allowlist_outcome(r#"{"status":"moved_to_quarantine"}"#);
        assert!(unknown.is_failure(), "{unknown:?}");
        assert!(!unknown.removed());
        let garbage = parse_allowlist_outcome("not json at all");
        match garbage {
            AllowlistOutcome::Failed(message) => {
                assert!(message.contains("allowlist-remove JSON"), "{message}")
            }
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    #[test]
    fn an_elevated_removal_runs_the_service_directly_and_reads_its_file() {
        let dir = temp_dir("direct_removed");
        let document = r#"{"status":"removed","entries":0,"removed_sha256":"cd34"}"#;
        let out = dir.join(format!("allowlist-remove-99-{}.json", std::process::id()));
        std::fs::write(&out, document).expect("write");
        let runner = Fake::ok("");
        let launcher = FakeLauncher::new(ElevationOutcome::Failed("must not be used".to_string()));
        let outcome = allowlist_outcome(
            &runner,
            &launcher,
            Path::new("blackwall-svc.exe"),
            r"C:\Apps\agent.exe",
            true,
            &dir,
            99,
        );
        assert_eq!(
            outcome,
            AllowlistOutcome::Removed {
                removed_sha256: Some("cd34".to_string()),
                entries: 0
            }
        );
        assert!(
            !launcher.called(),
            "an elevated tray must remove the decision directly"
        );
        let calls = runner.calls.borrow();
        let args = &calls.last().expect("one run").1;
        assert_eq!(args[0], "--allowlist-remove");
        assert!(args.contains(&"--out".to_string()));
        assert!(args.contains(&out.display().to_string()));
        assert!(
            !out.exists(),
            "the direct run's report is removed after reading (no stale answer survives)"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_standard_users_removal_goes_through_uac_and_answers_from_the_file() {
        let dir = temp_dir("elevated_removed");
        let launcher = FakeLauncher::new(ElevationOutcome::Finished {
            exit_code: 0,
            elapsed_ms: 1200,
        })
        .writing(r#"{"status":"removed","entries":1,"removed_sha256":"ef56"}"#);
        let runner = Fake::ok("must not be used");
        let outcome = allowlist_outcome(
            &runner,
            &launcher,
            Path::new("blackwall-svc.exe"),
            r"C:\Apps\agent.exe",
            false,
            &dir,
            3,
        );
        assert!(outcome.removed(), "{outcome:?}");
        assert!(launcher.called(), "a standard user needs the shell's runas");
        assert!(
            runner.calls.borrow().is_empty(),
            "the child must not run unelevated as well"
        );
        // The temporary report is the tray's own file: it is removed after reading.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(leftovers.is_empty(), "left behind: {leftovers:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_declined_removal_is_a_notice_and_changes_nothing() {
        let dir = temp_dir("declined");
        let launcher = FakeLauncher::new(ElevationOutcome::Declined);
        let runner = Fake::ok("must not be used");
        let outcome = allowlist_outcome(
            &runner,
            &launcher,
            Path::new("blackwall-svc.exe"),
            r"C:\Apps\agent.exe",
            false,
            &dir,
            4,
        );
        assert_eq!(outcome, AllowlistOutcome::Declined);
        assert!(!outcome.removed());
        assert!(!outcome.is_failure(), "declining is not an error");
        assert!(outcome
            .message(r"C:\Apps\agent.exe")
            .contains("허용 목록은 그대로"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_direct_run_that_says_nothing_is_a_failure() {
        let dir = temp_dir("silent_child");
        let runner = Fake {
            output: Ok(CommandOutput {
                code: 2,
                stdout: String::new(),
                stderr: "cannot write allowlist.json".to_string(),
                timed_out: false,
                cancelled: false,
            }),
            calls: RefCell::new(Vec::new()),
        };
        let launcher = FakeLauncher::new(ElevationOutcome::Failed("unused".to_string()));
        let outcome = allowlist_outcome(
            &runner,
            &launcher,
            Path::new("blackwall-svc.exe"),
            r"C:\Apps\agent.exe",
            true,
            &dir,
            5,
        );
        match &outcome {
            AllowlistOutcome::Failed(message) => {
                assert!(message.contains("allowlist.json"), "{message}")
            }
            other => panic!("expected a failure, got {other:?}"),
        }
        assert!(outcome
            .message(r"C:\Apps\agent.exe")
            .contains("제거하지 못했습니다"));
        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------------------
    // Issue #36: a standard-user control action through UAC
    // -----------------------------------------------------------------------------------

    #[test]
    fn a_standard_user_action_goes_through_runas_and_reads_its_report_back() {
        let dir = temp_dir("action_elevated");
        let action = blackwall_core::ipc::UserAction::FalsePositiveResume {
            pid: 33952,
            add_to_whitelist: true,
            note: Some("dashboard: false positive resume".to_string()),
        };
        let launcher = FakeLauncher::new(ElevationOutcome::Finished {
            exit_code: 0,
            elapsed_ms: 900,
        })
        .writing(
            "action=false_positive_resume\npid=33952\naccepted=true\ndetail=resume:33952:ok unblock:33952:ok\n",
        );
        let outcome = action_outcome(
            &launcher,
            Path::new("blackwall-tray.exe"),
            &action,
            false,
            &dir,
            1_765_500_000_000,
        );
        assert!(launcher.called(), "a standard user must get the UAC child");
        let calls = launcher.calls.borrow();
        let (program, args) = calls.last().expect("a launch");
        assert_eq!(program, Path::new("blackwall-tray.exe"));
        assert_eq!(args[0], "--action");
        assert_eq!(args[1], "false_positive_resume");
        assert_eq!(&args[2..4], ["--pid", "33952"]);
        assert_eq!(args[args.len() - 2], "--out");
        // The report file the child wrote is removed after reading.
        let out = dir.join(format!(
            "action-elevated-1765500000000-{}.txt",
            std::process::id()
        ));
        assert!(!out.exists(), "the temporary report is cleaned up");
        assert_eq!(
            outcome,
            elevate::ActionOutcome::Accepted {
                action: "false_positive_resume".to_string(),
                pid: Some(33952),
                detail: "resume:33952:ok unblock:33952:ok".to_string(),
            }
        );
        assert_eq!(
            outcome.message(),
            "false_positive_resume: resume:33952:ok unblock:33952:ok"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_declined_action_prompt_is_a_notice_and_no_report_is_left() {
        let dir = temp_dir("action_declined");
        let action = blackwall_core::ipc::UserAction::HostIsolate {
            reason: Some("tray: one-click host isolation".to_string()),
        };
        let launcher = FakeLauncher::new(ElevationOutcome::Declined).writing("stale action report");
        let outcome = action_outcome(
            &launcher,
            Path::new("blackwall-tray.exe"),
            &action,
            false,
            &dir,
            42,
        );
        assert_eq!(outcome, elevate::ActionOutcome::Declined);
        assert_eq!(outcome.message(), elevate::ACTION_DECLINED_NOTICE);
        assert!(!outcome.is_failure(), "a declined prompt is not an error");
        assert!(launcher.called());
        assert_eq!(launcher.calls.borrow().last().unwrap().1[1], "host_isolate");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_action_child_that_times_out_without_a_report_says_it_may_still_be_running() {
        let dir = temp_dir("action_timeout");
        let action = blackwall_core::ipc::UserAction::Terminate {
            pid: 22412,
            group_id: Some(22412),
        };
        let launcher = FakeLauncher::new(ElevationOutcome::TimedOut {
            elapsed_ms: 180_000,
        });
        let outcome = action_outcome(
            &launcher,
            Path::new("blackwall-tray.exe"),
            &action,
            false,
            &dir,
            7,
        );
        assert_eq!(
            outcome,
            elevate::ActionOutcome::StillRunning(elevate::ACTION_STILL_RUNNING_NOTICE.to_string())
        );
        assert!(!outcome.accepted());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_refused_elevated_action_is_reported_with_the_service_reason() {
        let dir = temp_dir("action_refused");
        let action = blackwall_core::ipc::UserAction::HostUnisolate;
        let launcher = FakeLauncher::new(ElevationOutcome::Finished {
            exit_code: 4,
            elapsed_ms: 300,
        })
        .writing("action=host_unisolate\naccepted=false\ndetail=not_authorized\n");
        let outcome = action_outcome(
            &launcher,
            Path::new("blackwall-tray.exe"),
            &action,
            false,
            &dir,
            9,
        );
        assert_eq!(
            outcome,
            elevate::ActionOutcome::Refused {
                action: "host_unisolate".to_string(),
                detail: "not_authorized".to_string(),
            }
        );
        assert!(outcome.message().contains("거부됨"));
        std::fs::remove_dir_all(&dir).ok();
    }
}
