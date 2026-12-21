//! UAC elevation for the one doctor run that has to write under `%ProgramData%`.
//!
//! `%ProgramData%\BlackWall` is `SYSTEM`/`Administrators` full and `Users` read-only since
//! hardening wave 12, so a standard user's `[손상 파일 자동 복구]` can read every check but
//! cannot rename a corrupt `intel.db` aside. The repair therefore has to run **elevated**,
//! and the only supported way for an unelevated process to ask for that is the shell's
//! `runas` verb (`ShellExecuteExW`).
//!
//! ```text
//! tray (standard user)                      blackwall-svc.exe (administrator)
//! ───────────────────────                   ─────────────────────────────────
//! ShellExecuteExW(lpVerb="runas")  ──UAC──▶ --doctor --repair --json --out <file>
//! WaitForSingleObject(hProcess)             writes ONE JSON document, exits
//! read <file> (link + size guarded)  ◀──────
//! delete <file>
//! ```
//!
//! Three properties are deliberate, and each one is a failure mode avoided:
//!
//! 1. **Never elevated by accident.** The tray itself must stay unelevated (it shows a
//!    notification icon in the user's session and must never hold administrator rights for
//!    that). So the tray asks for elevation *per run*, never for itself, and only for the
//!    repair pass. A rescan (`--no-repair`) is read-only and runs as an ordinary child.
//! 2. **`--out`, not stdout.** `ShellExecuteExW` has no way to hand the parent a pipe, so the
//!    elevated child writes its document to a file the user owns (`%LOCALAPPDATA%`), and the
//!    tray reads it back **without following links and with a size cap** — an elevated
//!    process wrote that file, and a file in a user-writable folder is exactly where a
//!    symlink planted by something else would redirect the read.
//! 3. **A declined UAC prompt is not an error.** `ERROR_CANCELLED` (1223) is the user saying
//!    no, which is their right and leaves the machine exactly as it was. The tab says
//!    "관리자 권한 승인을 취소했습니다" as a notice, not as a red failure.
//!
//! The state machine ([`plan`], [`finish`], [`quote_parameters`], [`read_out`]) is pure and
//! tested on Linux; only [`run_elevated`] and [`is_elevated`] touch Win32.

#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

/// Environment variable that overrides how long the tray waits for the elevated run.
pub const TIMEOUT_ENV: &str = "BLACKWALL_ELEVATE_TIMEOUT_SECS";
/// Default wait for one elevated doctor run, in seconds.
///
/// The doctor is bounded by its own checks (a 3 s kernel-port probe, a 20 s WFP drain, a
/// database `quick_check`), so three minutes is generous. The wait is *bounded* — the UI
/// must never hang because a UAC prompt was answered and the child then wedged — but the
/// child is **not killed** when it runs out: it is an elevated repair, and killing it
/// between the rename and the recreate is worse than letting it finish (see [`finish`]).
pub const DEFAULT_TIMEOUT_SECS: u64 = 180;
/// Largest `--out` document the tray will read back (4 MiB).
///
/// The real document is a few tens of KiB; the cap exists so a file that something else
/// grew (or a device path) cannot make the tray allocate until it dies.
pub const MAX_OUT_BYTES: u64 = 4 * 1024 * 1024;

/// The user-facing sentence for a declined UAC prompt.
pub const DECLINED_NOTICE: &str = "관리자 권한 승인을 취소했습니다 — 수리는 실행하지 않았고, 보호 상태는 그대로입니다. [전체 다시 점검]은 관리자 권한 없이 실행됩니다.";

/// The user-facing sentence for a declined UAC prompt on `[허용 목록에서 제거]`.
pub const ALLOWLIST_DECLINED_NOTICE: &str = "관리자 권한 승인을 취소했습니다 — 허용 목록은 그대로이고, 그 경로의 프로그램은 계속 차단됩니다. 보호 상태는 바뀌지 않았습니다.";

/// The user-facing sentence for a declined UAC prompt on a control action
/// (`[오탐: 재개]` / `[격리 해제]` / `[프로세스 종료]` / `[호스트 전체 격리·해제]`, issue #36).
pub const ACTION_DECLINED_NOTICE: &str =
    "관리자 권한 승인을 취소했습니다 — 요청한 조치는 실행하지 않았고, 보호 상태는 그대로입니다.";

/// The notice when the elevated control-action child did not finish inside the wait.
pub const ACTION_STILL_RUNNING_NOTICE: &str = "관리자 권한 조치가 제한 시간 안에 끝나지 않았습니다. 승인 창을 [예]로 누르셨다면 조치는 계속 진행 중이며, 잠시 뒤 상태를 다시 확인해 주십시오.";

/// How long to wait for the elevated child.
pub fn timeout() -> Duration {
    std::env::var(TIMEOUT_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
}

/// What one doctor run should do about privilege.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Launch {
    /// Run as an ordinary child of the tray (stdout carries the document).
    Direct {
        /// Arguments for the child.
        args: Vec<String>,
    },
    /// Ask the shell for an elevated child that writes its document to `out_path`.
    Elevated {
        /// File the elevated child writes (`%LOCALAPPDATA%\BlackWall\temp\...json`).
        out_path: PathBuf,
        /// Arguments for the child, including `--out <path>`.
        args: Vec<String>,
    },
}

impl Launch {
    /// `true` when this run needs a UAC prompt.
    pub fn needs_elevation(&self) -> bool {
        matches!(self, Launch::Elevated { .. })
    }

    /// The file the answer is expected in, for the elevated case.
    pub fn out_path(&self) -> Option<&Path> {
        match self {
            Launch::Elevated { out_path, .. } => Some(out_path),
            Launch::Direct { .. } => None,
        }
    }

    /// The child's arguments.
    pub fn args(&self) -> &[String] {
        match self {
            Launch::Direct { args } => args,
            Launch::Elevated { args, .. } => args,
        }
    }
}

/// Decides what one doctor run needs.
///
/// * A **rescan** (`repair == false`) never elevates: every check reads, and `Users` has
///   read on the data folder by design.
/// * A **repair** from an **already elevated** tray runs directly: asking UAC for rights the
///   process already holds would only show a prompt that cannot be answered better.
/// * Anything else asks the shell for elevation, writing to a fresh file under `out_dir`.
pub fn plan(repair: bool, already_elevated: bool, out_dir: &Path, stamp: u64, pid: u32) -> Launch {
    if !repair || already_elevated {
        return Launch::Direct {
            args: doctor_args(repair, None),
        };
    }
    let out_path = out_dir.join(format!("doctor-elevated-{stamp}-{pid}.json"));
    Launch::Elevated {
        args: doctor_args(repair, Some(&out_path)),
        out_path,
    }
}

/// Arguments for one doctor run, optionally with `--out`.
pub fn doctor_args(repair: bool, out: Option<&Path>) -> Vec<String> {
    let mut args = vec!["--doctor".to_string()];
    args.push(if repair { "--repair" } else { "--no-repair" }.to_string());
    args.push("--json".to_string());
    if let Some(path) = out {
        args.push("--out".to_string());
        args.push(path.display().to_string());
    }
    args
}

/// Arguments for one `--allowlist-remove` run (hardening wave 14).
///
/// The image path is **one** argument: it is quoted later, as a whole, by
/// [`quote_parameters`] — a Korean or spaced path must arrive at the elevated child as a
/// single token, not as two arguments it would read as a path and a flag.
///
/// `--out` is always present, even when the child runs as an ordinary child of the tray: one
/// contract for both paths means one parser, one failure mode, and no branch that is only
/// exercised on a machine where the tray happens to be elevated.
pub fn allowlist_args(image: &str, out: &Path) -> Vec<String> {
    vec![
        "--allowlist-remove".to_string(),
        image.to_string(),
        "--json".to_string(),
        "--out".to_string(),
        out.display().to_string(),
    ]
}

/// The report file one allowlist removal writes.
///
/// Per run (stamp) and per process (pid), so two presses, or two tray instances, can never
/// read each other's answer — the same rule the doctor's report follows.
pub fn allowlist_out_path(out_dir: &Path, stamp: u64, pid: u32) -> PathBuf {
    out_dir.join(format!("allowlist-remove-{stamp}-{pid}.json"))
}

/// Decides what one allowlist removal needs.
///
/// Unlike the doctor there is no read-only variant: removing a decision writes
/// `%ProgramData%\BlackWall\allowlist.json`, which `Users` may not write since wave 12. So an
/// unelevated tray always asks the shell for `runas`, and an already elevated tray runs the
/// same command as an ordinary child. Both write their answer to the same kind of file.
pub fn allowlist_plan(
    already_elevated: bool,
    out_dir: &Path,
    stamp: u64,
    pid: u32,
    image: &str,
) -> Launch {
    let out_path = allowlist_out_path(out_dir, stamp, pid);
    let args = allowlist_args(image, &out_path);
    if already_elevated {
        Launch::Direct { args }
    } else {
        Launch::Elevated { args, out_path }
    }
}

/// How one control action reaches the service (issue #36).
///
/// The service's [`authz`] refuses a control action from a standard user token with
/// `elevation_required` (fail-closed, by design) — the dashboard and the tray therefore have to
/// ask the shell for elevation themselves, the same way the doctor repair and the allowlist
/// removal do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionLaunch {
    /// This process already holds an elevated token: send the action over the IPC pipe as
    /// before. Asking UAC for rights the process already has would only add a prompt.
    Direct {
        /// The action to send in-process.
        action: blackwall_core::ipc::UserAction,
    },
    /// Ask the shell for an elevated `blackwall-tray --action … --out <file>` child.
    Elevated {
        /// Arguments for the child, including `--out <path>`.
        args: Vec<String>,
        /// File the elevated child writes its report to.
        out_path: PathBuf,
    },
}

impl ActionLaunch {
    /// `true` when this action needs a UAC prompt.
    pub fn needs_elevation(&self) -> bool {
        matches!(self, ActionLaunch::Elevated { .. })
    }

    /// The child's arguments, empty for the direct path.
    pub fn args(&self) -> &[String] {
        match self {
            ActionLaunch::Direct { .. } => &[],
            ActionLaunch::Elevated { args, .. } => args,
        }
    }

    /// The file the answer is expected in, for the elevated case.
    pub fn out_path(&self) -> Option<&Path> {
        match self {
            ActionLaunch::Elevated { out_path, .. } => Some(out_path),
            ActionLaunch::Direct { .. } => None,
        }
    }
}

/// Arguments for one headless `--action` run (the elevated child of a standard-user tray).
///
/// The same command line the user would type (`blackwall-tray --action false-positive-resume
/// --pid 4242 --out <file>`): the elevated child sends the action over its own elevated token,
/// and its report text is read back from `--out`.
pub fn action_args(action: &blackwall_core::ipc::UserAction, out: &Path) -> Vec<String> {
    use blackwall_core::ipc::UserAction;
    let mut args = vec!["--action".to_string(), action.name().to_string()];
    match action {
        UserAction::FalsePositiveResume {
            pid,
            add_to_whitelist,
            note,
        } => {
            args.push("--pid".to_string());
            args.push(pid.to_string());
            if !*add_to_whitelist {
                args.push("--no-whitelist".to_string());
            }
            if let Some(note) = note {
                args.push("--note".to_string());
                args.push(note.clone());
            }
        }
        UserAction::Terminate { pid, .. } => {
            args.push("--pid".to_string());
            args.push(pid.to_string());
        }
        UserAction::HostIsolate { reason } => {
            if let Some(reason) = reason {
                args.push("--note".to_string());
                args.push(reason.clone());
            }
        }
        UserAction::HostUnisolate => {}
    }
    args.push("--out".to_string());
    args.push(out.display().to_string());
    args
}

/// The report file one elevated control action writes (per run and per process).
pub fn action_out_path(out_dir: &Path, stamp: u64, pid: u32) -> PathBuf {
    out_dir.join(format!("action-elevated-{stamp}-{pid}.txt"))
}

/// Decides what one control action needs.
///
/// * **Already elevated** (the CI runner, or a tray started with `runas`): send it over the pipe
///   in-process — exactly what the tray did before issue #36.
/// * **Standard user**: run `blackwall-tray --action … --out <file>` through `ShellExecuteExW
///   runas`; the elevated child holds the token the service's `authz` requires, and its report
///   is read back from the file.
pub fn action_plan(
    action: &blackwall_core::ipc::UserAction,
    already_elevated: bool,
    out_dir: &Path,
    stamp: u64,
    pid: u32,
) -> ActionLaunch {
    if already_elevated {
        return ActionLaunch::Direct {
            action: action.clone(),
        };
    }
    let out_path = action_out_path(out_dir, stamp, pid);
    let args = action_args(action, &out_path);
    ActionLaunch::Elevated { args, out_path }
}

/// What one control action answered, in the words the tray shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionOutcome {
    /// The service executed the decision.
    Accepted {
        /// Action name as the service reports it.
        action: String,
        /// Affected PID, when the action targets one.
        pid: Option<u32>,
        /// The service's own detail line.
        detail: String,
    },
    /// The service refused the decision (for example `elevation_required`).
    Refused {
        /// Action name.
        action: String,
        /// The service's refusal detail.
        detail: String,
    },
    /// The user declined the UAC prompt (`ERROR_CANCELLED`). Not an error.
    Declined,
    /// The elevated child did not finish inside the wait; it may still be running.
    StillRunning(String),
    /// The action could not be attempted or its report could not be read.
    Failed(String),
}

impl ActionOutcome {
    /// The one sentence the tray/dashboard shows for this outcome.
    pub fn message(&self) -> String {
        match self {
            ActionOutcome::Accepted { action, detail, .. } => format!("{action}: {detail}"),
            ActionOutcome::Refused { action, detail } => {
                format!("{action} 거부됨: {detail}")
            }
            ActionOutcome::Declined => ACTION_DECLINED_NOTICE.to_string(),
            ActionOutcome::StillRunning(message) => message.clone(),
            ActionOutcome::Failed(error) => error.clone(),
        }
    }

    /// `true` when the service executed the decision.
    pub fn accepted(&self) -> bool {
        matches!(self, ActionOutcome::Accepted { .. })
    }

    /// `true` when the action failed loudly (a declined prompt is a notice, not a failure).
    pub fn is_failure(&self) -> bool {
        matches!(self, ActionOutcome::Failed(_))
    }
}

/// Parses the text report a headless `--action … --out <file>` run wrote.
///
/// The report is the same `key=value` lines `blackwall-tray --action` prints:
/// `action=…`, `pid=…`, `accepted=true|false|unknown`, `detail=…`.
pub fn parse_action_report(text: &str) -> ActionOutcome {
    let mut action: Option<String> = None;
    let mut pid: Option<u32> = None;
    let mut accepted: Option<String> = None;
    let mut detail = String::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "action" => action = Some(value.trim().to_string()),
            "pid" => pid = value.trim().parse::<u32>().ok(),
            "accepted" => accepted = Some(value.trim().to_string()),
            "detail" => detail = value.trim().to_string(),
            _ => {}
        }
    }
    let Some(action) = action.filter(|name| !name.is_empty()) else {
        return ActionOutcome::Failed(format!(
            "조치 보고서에 action 항목이 없습니다 ({})",
            text.trim().chars().take(120).collect::<String>()
        ));
    };
    match accepted.as_deref() {
        Some("true") => ActionOutcome::Accepted {
            action,
            pid,
            detail,
        },
        Some("false") => ActionOutcome::Refused { action, detail },
        Some("unknown") => {
            ActionOutcome::Failed(format!("{action}: 서비스 응답 확인 불가 ({detail})"))
        }
        other => ActionOutcome::Failed(format!(
            "{action}: 조치 보고서의 accepted 값이 올바르지 않습니다 ({other:?})"
        )),
    }
}

/// One Windows command-line argument, quoted the way `CommandLineToArgvW` reads it.
///
/// `ShellExecuteExW` takes one `lpParameters` string, so the arguments are joined here rather
/// than by the OS. Korean folder names, spaces (`C:\Program Files\BlackWall`) and the trailing
/// backslash of a directory path all appear in real command lines, and getting the rule wrong
/// means the elevated child runs on the wrong path — with administrator rights.
pub fn quote_argument(argument: &str) -> String {
    if !argument.is_empty()
        && !argument
            .chars()
            .any(|character| character == ' ' || character == '\t' || character == '"')
    {
        return argument.to_string();
    }
    let mut quoted = String::with_capacity(argument.len() + 2);
    quoted.push('"');
    let mut backslashes = 0usize;
    for character in argument.chars() {
        match character {
            '\\' => backslashes += 1,
            '"' => {
                // Double the backslashes that precede a quote, then escape the quote.
                for _ in 0..(backslashes * 2 + 1) {
                    quoted.push('\\');
                }
                quoted.push('"');
                backslashes = 0;
            }
            other => {
                for _ in 0..backslashes {
                    quoted.push('\\');
                }
                backslashes = 0;
                quoted.push(other);
            }
        }
    }
    // Backslashes before the closing quote must be doubled too.
    for _ in 0..(backslashes * 2) {
        quoted.push('\\');
    }
    quoted.push('"');
    quoted
}

/// `args` joined into one `lpParameters` string.
pub fn quote_parameters(args: &[String]) -> String {
    args.iter()
        .map(|argument| quote_argument(argument))
        .collect::<Vec<_>>()
        .join(" ")
}

/// How the elevated child ended, before its document is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationOutcome {
    /// The child exited (any code — `1` means a check failed and is still an answer).
    Finished {
        /// Process exit code.
        exit_code: i32,
        /// Wall-clock milliseconds the wait took.
        elapsed_ms: u64,
    },
    /// The user declined the UAC prompt (`ERROR_CANCELLED`).
    Declined,
    /// The wait ran out. The child may still be running (it is not killed).
    TimedOut {
        /// How long the tray waited.
        elapsed_ms: u64,
    },
    /// The shell could not start the child at all.
    Failed(String),
}

/// The answer of one elevated run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevatedAnswer {
    /// The document the child wrote.
    Document(String),
    /// The user declined elevation (notice, not an error).
    Declined,
    /// The wait ran out without a document; the child may still be working.
    StillRunning(String),
    /// Something went wrong that the user should read as a failure.
    Failed(String),
}

/// Reads the `--out` document an elevated run left.
///
/// Refuses a link (a reparse point in a user-writable folder can point anywhere, and this
/// read is of a file written *with administrator rights*), refuses a non-regular file, and
/// refuses anything over [`MAX_OUT_BYTES`]. **Reading is not deleting**: the caller that owns
/// the path ([`finish`], for the tray's own temporary file) removes it, while a user who named
/// the path (`--doctor-from-out`) keeps what they asked to look at.
pub fn read_out(path: &Path) -> Result<String, String> {
    match blackwall_core::links::link_at(path) {
        Ok(Some(kind)) => {
            return Err(format!(
                "{}: {} is not read — it may point somewhere else",
                path.display(),
                kind.describe()
            ));
        }
        Ok(None) => {}
        Err(err) => return Err(format!("{}: {err}", path.display())),
    }

    let metadata =
        std::fs::symlink_metadata(path).map_err(|err| format!("{}: {err}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "{}: not a regular file, so nothing is read",
            path.display()
        ));
    }
    if metadata.len() > MAX_OUT_BYTES {
        return Err(format!(
            "{}: {} bytes exceeds the {} byte report cap",
            path.display(),
            metadata.len(),
            MAX_OUT_BYTES
        ));
    }

    std::fs::read_to_string(path).map_err(|err| {
        format!(
            "{}: the elevated run's report could not be read: {err}",
            path.display()
        )
    })
}

/// Removes the tray's own temporary report (best effort; a link is unlinked, never followed).
fn discard(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Turns a launch outcome plus the `--out` file into the answer to show.
///
/// The order matters: a timed-out run whose file already exists **is** an answer (the child
/// finished writing just as the tray stopped waiting), and a finished run without a file is a
/// failure even when the exit code is 0 — that is a doctor that said nothing.
pub fn finish(out_path: &Path, outcome: ElevationOutcome) -> ElevatedAnswer {
    let answer = match outcome {
        ElevationOutcome::Declined => ElevatedAnswer::Declined,
        ElevationOutcome::Failed(reason) => ElevatedAnswer::Failed(reason),
        ElevationOutcome::Finished { exit_code, .. } => match read_out(out_path) {
            Ok(text) => ElevatedAnswer::Document(text),
            Err(err) if !out_path.exists() => ElevatedAnswer::Failed(format!(
                "the elevated doctor exited {exit_code} without writing its report ({err})"
            )),
            Err(err) => ElevatedAnswer::Failed(err),
        },
        ElevationOutcome::TimedOut { elapsed_ms } => match read_out(out_path) {
            Ok(text) => ElevatedAnswer::Document(text),
            Err(_) => ElevatedAnswer::StillRunning(format!(
                "관리자 권한 수리가 {}초 안에 끝나지 않았습니다. 중단하지 않고 계속 진행 중이며, 끝나면 [전체 다시 점검]으로 결과를 확인하십시오.",
                elapsed_ms / 1_000
            )),
        },
    };
    // The path is the tray's own (`plan` built it under %LOCALAPPDATA%\BlackWall\temp), so it
    // is removed whatever the answer was: no doctor JSON and no path from an elevated run is
    // left behind, and a stale document can never be read as this run's answer next time.
    discard(out_path);
    answer
}

/// `true` when **this** process already holds an elevated token (never, off Windows).
#[cfg(windows)]
pub fn is_elevated() -> bool {
    imp::is_elevated()
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

/// Runs `program` elevated through the shell and waits, bounded, for it.
#[cfg(windows)]
pub fn run_elevated(program: &Path, args: &[String], wait: Duration) -> ElevationOutcome {
    imp::run_elevated(program, args, wait)
}

/// Elevation does not exist off Windows; the caller plans a direct run there.
#[cfg(not(windows))]
pub fn run_elevated(_program: &Path, _args: &[String], _wait: Duration) -> ElevationOutcome {
    ElevationOutcome::Failed("elevation is a Windows feature".to_string())
}

/// Current wall-clock milliseconds.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Parses the document an elevated run wrote.
pub fn parse_document(text: &str) -> Result<Value, String> {
    serde_json::from_str::<Value>(text.trim()).map_err(|err| {
        format!(
            "elevated doctor JSON: {err} ({})",
            text.trim().chars().take(160).collect::<String>()
        )
    })
}

#[cfg(windows)]
mod imp {
    use std::path::Path;
    use std::time::{Duration, Instant};

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject,
    };
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
        SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    use super::{quote_parameters, ElevationOutcome};

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: handle owned by this guard.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// `true` when this process token is elevated.
    pub fn is_elevated() -> bool {
        let mut token = HANDLE::default();
        // SAFETY: pseudo handle of this process; `token` is a valid out-parameter.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
            return false;
        }
        let token = OwnedHandle(token);

        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned: u32 = 0;
        let size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        // SAFETY: buffer and declared size match `TOKEN_ELEVATION`.
        let status = unsafe {
            GetTokenInformation(
                token.0,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut std::ffi::c_void),
                size,
                &mut returned,
            )
        };
        status.is_ok() && elevation.TokenIsElevated != 0
    }

    /// Shell-launches the service with `runas`, hides its window and waits for it.
    pub fn run_elevated(program: &Path, args: &[String], wait: Duration) -> ElevationOutcome {
        let started = Instant::now();
        let file = wide(&program.display().to_string());
        let verb = wide("runas");
        let parameters = wide(&quote_parameters(args));
        let directory = program
            .parent()
            .map(|parent| wide(&parent.display().to_string()))
            .unwrap_or_else(|| wide(""));

        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            // NOCLOSEPROCESS: we need the handle to wait on. FLAG_NO_UI: a failure comes back
            // as an error code instead of a message box on a machine nobody is looking at.
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC,
            hwnd: Default::default(),
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(parameters.as_ptr()),
            lpDirectory: PCWSTR(directory.as_ptr()),
            nShow: SW_HIDE.0,
            hInstApp: Default::default(),
            lpIDList: std::ptr::null_mut(),
            lpClass: PCWSTR::null(),
            hkeyClass: Default::default(),
            dwHotKey: 0,
            Anonymous: Default::default(),
            hProcess: HANDLE::default(),
        };

        // SAFETY: `info` is a fully initialised SHELLEXECUTEINFOW and every string pointer
        // lives for the duration of the call.
        if let Err(err) = unsafe { ShellExecuteExW(&mut info) } {
            let code = err.code();
            // ERROR_CANCELLED is the user pressing "No" on the UAC prompt. It is not a
            // failure: nothing was attempted and nothing changed.
            if code == ERROR_CANCELLED.to_hresult() {
                return ElevationOutcome::Declined;
            }
            // The error carries no message for a declined prompt on some builds, so the raw
            // code is included: it is what a support report needs.
            return ElevationOutcome::Failed(format!(
                "ShellExecuteExW runas failed: {err} (code 0x{:08X}, last error {:?})",
                code.0 as u32,
                // SAFETY: reads the thread-local last error.
                unsafe { GetLastError() }
            ));
        }

        if info.hProcess.is_invalid() {
            return ElevationOutcome::Failed(
                "the shell reported success but handed back no process handle".to_string(),
            );
        }
        let process = OwnedHandle(info.hProcess);

        let deadline = started + wait;
        loop {
            // SAFETY: `process.0` is a live process handle from ShellExecuteExW.
            let waited = unsafe { WaitForSingleObject(process.0, 200) };
            if waited == WAIT_OBJECT_0 {
                let mut code: u32 = 0;
                // SAFETY: same live handle; `code` is a valid out-parameter.
                if unsafe { GetExitCodeProcess(process.0, &mut code) }.is_err() {
                    return ElevationOutcome::Failed(
                        "GetExitCodeProcess failed for the elevated doctor".to_string(),
                    );
                }
                return ElevationOutcome::Finished {
                    exit_code: code as i32,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                };
            }
            if waited != WAIT_TIMEOUT {
                return ElevationOutcome::Failed(format!(
                    "WaitForSingleObject returned {waited:?} for the elevated doctor"
                ));
            }
            if Instant::now() >= deadline {
                // Deliberately NOT terminated: an elevated repair interrupted between
                // "rename the corrupt file" and "recreate it" is worse than a slow repair.
                return ElevationOutcome::TimedOut {
                    elapsed_ms: started.elapsed().as_millis() as u64,
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rescan_never_asks_for_elevation() {
        let launch = plan(
            false,
            false,
            Path::new(r"C:\Users\me\AppData\Local\BlackWall\temp"),
            7,
            42,
        );
        assert!(!launch.needs_elevation());
        assert_eq!(launch.args(), doctor_args(false, None));
        assert_eq!(
            launch.args(),
            vec!["--doctor", "--no-repair", "--json"],
            "a rescan is read-only and needs no rights"
        );
        assert!(launch.out_path().is_none());
    }

    #[test]
    fn a_repair_from_an_unelevated_tray_asks_the_shell_for_runas() {
        let dir = Path::new(r"C:\Users\me\AppData\Local\BlackWall\temp");
        let launch = plan(true, false, dir, 1_765_500_000_000, 4242);
        assert!(launch.needs_elevation());
        let out = launch.out_path().expect("an out file").to_path_buf();
        assert_eq!(
            out,
            dir.join("doctor-elevated-1765500000000-4242.json"),
            "the file is per run and per process"
        );
        assert_eq!(
            launch.args(),
            vec![
                "--doctor",
                "--repair",
                "--json",
                "--out",
                out.display().to_string().as_str()
            ]
        );
    }

    #[test]
    fn an_already_elevated_tray_repairs_directly() {
        let launch = plan(true, true, Path::new(r"C:\Temp"), 9, 1);
        assert!(!launch.needs_elevation());
        assert_eq!(launch.args(), vec!["--doctor", "--repair", "--json"]);
    }

    #[test]
    fn two_runs_do_not_share_a_report_file() {
        let dir = Path::new(r"C:\Temp");
        let first = plan(true, false, dir, 1, 100);
        let second = plan(true, false, dir, 2, 100);
        assert_ne!(first.out_path(), second.out_path());
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 14: `[허용 목록에서 제거]` — the command, its file, and a declined prompt
    // -----------------------------------------------------------------------------------

    #[test]
    fn removing_an_allowlist_entry_from_a_standard_user_asks_for_runas() {
        let dir = Path::new(r"C:\Users\me\AppData\Local\BlackWall\temp");
        let launch = allowlist_plan(false, dir, 1_765_500_000_000, 4242, r"C:\Apps\agent.exe");
        assert!(
            launch.needs_elevation(),
            "%ProgramData%\\BlackWall\\allowlist.json is not writable by Users (wave 12), so \
             the removal has to be elevated"
        );
        let out = launch.out_path().expect("an out file").to_path_buf();
        assert_eq!(
            out,
            dir.join("allowlist-remove-1765500000000-4242.json"),
            "the report is per run and per process"
        );
        assert_eq!(
            launch.args(),
            vec![
                "--allowlist-remove",
                r"C:\Apps\agent.exe",
                "--json",
                "--out",
                out.display().to_string().as_str()
            ]
        );
    }

    #[test]
    fn an_already_elevated_tray_removes_the_entry_directly() {
        let dir = Path::new(r"C:\Temp");
        let launch = allowlist_plan(true, dir, 5, 7, r"C:\Apps\agent.exe");
        assert!(!launch.needs_elevation());
        // The direct run writes a report file too (`Launch::out_path` is a doctor concept —
        // a rescan has no file — so the removal path names it explicitly).
        let out = allowlist_out_path(dir, 5, 7);
        assert!(launch.args().contains(&out.display().to_string()));
        // The same argv as the elevated path: one parser, one failure mode.
        assert_eq!(launch.args(), allowlist_args(r"C:\Apps\agent.exe", &out));
        assert!(
            !launch.args().iter().any(|arg| arg == "--doctor"),
            "the removal command must not carry doctor flags"
        );
    }

    #[test]
    fn a_korean_path_with_a_space_reaches_the_elevated_child_as_one_argument() {
        // The user's program can live under a Korean profile folder with a space in it; a
        // misquoted `lpParameters` would hand the elevated `--allowlist-remove` two arguments
        // and remove nothing (or the wrong entry).
        let dir = Path::new(r"C:\Temp");
        let image = r"C:\사용자\내 문서\Backup\agent.exe";
        let launch = allowlist_plan(false, dir, 1, 2, image);
        let parameters = quote_parameters(launch.args());
        // One quoted token between the flag and the next switch: that is what
        // `CommandLineToArgvW` hands the elevated child as argv[2].
        assert!(
            parameters
                .contains("--allowlist-remove \"C:\\사용자\\내 문서\\Backup\\agent.exe\" --json"),
            "{parameters}"
        );
    }

    #[test]
    fn a_declined_allowlist_removal_leaves_no_report_and_says_so() {
        // A declined prompt is the user's right and changes nothing; the button must say that
        // instead of showing a red error, and no half-run report may survive to be read as a
        // later answer.
        let dir = temp_dir("allowlist_declined");
        let out = dir.join("allowlist-remove.json");
        std::fs::write(&out, br#"{"status":"removed"}"#).expect("stale file");

        let answer = finish(&out, ElevationOutcome::Declined);
        assert_eq!(answer, ElevatedAnswer::Declined);
        assert!(!out.exists(), "a stale report is cleaned up");
        assert!(ALLOWLIST_DECLINED_NOTICE.contains("허용 목록은 그대로"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn arguments_with_spaces_and_korean_names_stay_one_argument() {
        assert_eq!(quote_argument("--doctor"), "--doctor");
        assert_eq!(
            quote_argument(r"C:\Program Files\BlackWall\blackwall-svc.exe"),
            r#""C:\Program Files\BlackWall\blackwall-svc.exe""#
        );
        assert_eq!(
            quote_argument(r"C:\사용자\이재헌\AppData\Local\BlackWall\temp\doctor.json"),
            r"C:\사용자\이재헌\AppData\Local\BlackWall\temp\doctor.json",
            "a Korean path without a space needs no quotes — CommandLineToArgvW splits on space, tab and quote only"
        );
        assert_eq!(
            quote_argument(r"C:\사용자\내 문서\doctor.json"),
            r#""C:\사용자\내 문서\doctor.json""#
        );
        assert_eq!(quote_argument(""), r#""""#);
    }

    #[test]
    fn backslashes_and_quotes_follow_the_commandlinetoargvw_rule() {
        // A path that ends in a backslash (a directory) must not eat the closing quote.
        assert_eq!(
            quote_argument(r"C:\dir with space\"),
            r#""C:\dir with space\\""#
        );
        // An embedded quote is escaped with a backslash, and backslashes before it double.
        assert_eq!(quote_argument(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_argument(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(
            quote_parameters(&["--out".to_string(), r"C:\My Folder\a.json".to_string()]),
            r#"--out "C:\My Folder\a.json""#
        );
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_tray_elevate_{}_{}_{}",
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

    #[test]
    fn a_declined_prompt_is_a_notice_and_leaves_no_file() {
        let dir = temp_dir("declined");
        let out = dir.join("doctor.json");
        std::fs::write(&out, b"{}").expect("stale file");

        let answer = finish(&out, ElevationOutcome::Declined);
        assert_eq!(answer, ElevatedAnswer::Declined);
        assert!(!out.exists(), "the stale report is cleaned up too");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_finished_run_reads_its_document_and_deletes_it() {
        let dir = temp_dir("finished");
        let out = dir.join("doctor.json");
        std::fs::write(&out, br#"{"overall":"WARN","checks":[]}"#).expect("write");

        let answer = finish(
            &out,
            ElevationOutcome::Finished {
                exit_code: 1,
                elapsed_ms: 900,
            },
        );
        match answer {
            ElevatedAnswer::Document(text) => {
                assert!(text.contains("\"overall\":\"WARN\""));
                assert_eq!(parse_document(&text).expect("json")["overall"], "WARN");
            }
            other => panic!("expected a document, got {other:?}"),
        }
        assert!(
            !out.exists(),
            "the temporary report is deleted after reading"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_finished_run_without_a_document_is_a_failure_even_with_exit_zero() {
        let dir = temp_dir("nodoc");
        let out = dir.join("doctor.json");
        let answer = finish(
            &out,
            ElevationOutcome::Finished {
                exit_code: 0,
                elapsed_ms: 500,
            },
        );
        match answer {
            ElevatedAnswer::Failed(message) => {
                assert!(message.contains("without writing its report"), "{message}");
            }
            other => panic!("expected a failure, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_timeout_that_left_a_document_behind_is_an_answer() {
        let dir = temp_dir("late");
        let out = dir.join("doctor.json");
        std::fs::write(&out, br#"{"overall":"PASS"}"#).expect("write");
        let answer = finish(
            &out,
            ElevationOutcome::TimedOut {
                elapsed_ms: 180_000,
            },
        );
        assert!(matches!(answer, ElevatedAnswer::Document(_)));
        assert!(!out.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_timeout_without_a_document_says_the_run_is_still_going() {
        let dir = temp_dir("still");
        let out = dir.join("doctor.json");
        let answer = finish(
            &out,
            ElevationOutcome::TimedOut {
                elapsed_ms: 180_400,
            },
        );
        match answer {
            ElevatedAnswer::StillRunning(message) => {
                assert!(message.contains("180초"), "{message}");
                assert!(message.contains("계속 진행"), "{message}");
            }
            other => panic!("expected still-running, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_failed_launch_is_reported_and_cleans_up() {
        let dir = temp_dir("failed");
        let out = dir.join("doctor.json");
        std::fs::write(&out, b"{}").expect("write");
        let answer = finish(&out, ElevationOutcome::Failed("no shell".to_string()));
        assert_eq!(answer, ElevatedAnswer::Failed("no shell".to_string()));
        assert!(!out.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_oversized_report_is_refused_and_removed() {
        let dir = temp_dir("huge");
        let out = dir.join("doctor.json");
        std::fs::write(&out, vec![b'x'; (MAX_OUT_BYTES + 1) as usize]).expect("write");
        let error = read_out(&out).expect_err("must refuse");
        assert!(error.contains("report cap"), "{error}");
        assert!(
            out.exists(),
            "reading never deletes: the caller that owns the path decides (--doctor-from-out keeps it)"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_report_is_not_followed() {
        let dir = temp_dir("link");
        let secret = dir.join("secret.txt");
        std::fs::write(&secret, br#"{"overall":"PASS"}"#).expect("secret");
        let out = dir.join("doctor.json");
        std::os::unix::fs::symlink(&secret, &out).expect("symlink");

        let error = read_out(&out).expect_err("a link is not read");
        assert!(error.contains("not read"), "{error}");
        assert!(
            secret.exists() && out.exists(),
            "reading neither follows nor removes anything"
        );
        assert_eq!(
            std::fs::read_to_string(&secret).expect("target"),
            r#"{"overall":"PASS"}"#
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_directory_in_place_of_the_report_is_refused() {
        let dir = temp_dir("dirout");
        let out = dir.join("doctor.json");
        std::fs::create_dir_all(&out).expect("dir");
        let error = read_out(&out).expect_err("a directory is not a report");
        assert!(error.contains("not a regular file"), "{error}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_wait_is_bounded_and_configurable() {
        // The variable is process-wide, so this only asserts the default shape unless a
        // caller set it; `--elevation-plan` prints the value CI reads.
        let wait = timeout();
        assert!(wait.as_secs() >= 1);
        assert!(wait.as_secs() <= 3_600, "a wait of a day is not a wait");
    }

    #[test]
    fn a_korean_notice_explains_a_declined_prompt() {
        assert!(DECLINED_NOTICE.contains("취소"));
        assert!(DECLINED_NOTICE.contains("전체 다시 점검"));
        assert!(
            DECLINED_NOTICE
                .chars()
                .any(|character| ('\u{AC00}'..='\u{D7A3}').contains(&character)),
            "the notice is Korean"
        );
    }

    #[test]
    fn a_broken_document_is_reported_with_its_head() {
        let error = parse_document("this is not json").expect_err("bad");
        assert!(error.contains("elevated doctor JSON"), "{error}");
        assert!(error.contains("this is not json"), "{error}");
    }

    // -----------------------------------------------------------------------------------
    // Issue #36: control actions from a standard-user tray/dashboard go through UAC
    // -----------------------------------------------------------------------------------

    #[test]
    fn an_already_elevated_tray_sends_a_control_action_directly() {
        let dir = Path::new(r"C:\Temp");
        let action = blackwall_core::ipc::UserAction::FalsePositiveResume {
            pid: 4242,
            add_to_whitelist: true,
            note: Some("dashboard: false positive resume".to_string()),
        };
        let launch = action_plan(&action, true, dir, 1_765_500_000_000, 7700);
        assert!(
            !launch.needs_elevation(),
            "an elevated token is what the service's authz asks for"
        );
        assert_eq!(launch, ActionLaunch::Direct { action });
        assert!(launch.args().is_empty());
        assert!(launch.out_path().is_none());
    }

    #[test]
    fn a_standard_user_resume_runs_an_elevated_action_child_with_out() {
        let dir = Path::new(r"C:\Users\me\AppData\Local\BlackWall\temp");
        let action = blackwall_core::ipc::UserAction::FalsePositiveResume {
            pid: 22412,
            add_to_whitelist: true,
            note: Some("dashboard: false positive resume".to_string()),
        };
        let launch = action_plan(&action, false, dir, 1_765_500_000_000, 7700);
        assert!(launch.needs_elevation(), "runas=true for a standard user");
        let out = launch.out_path().expect("an out file").to_path_buf();
        assert_eq!(out, dir.join("action-elevated-1765500000000-7700.txt"));
        assert_eq!(
            launch.args(),
            vec![
                "--action",
                "false_positive_resume",
                "--pid",
                "22412",
                "--note",
                "dashboard: false positive resume",
                "--out",
                out.display().to_string().as_str(),
            ]
        );
    }

    #[test]
    fn every_control_action_has_its_headless_command_line() {
        let dir = Path::new(r"C:\Temp");
        // The resume without whitelisting carries `--no-whitelist`.
        let no_whitelist = action_plan(
            &blackwall_core::ipc::UserAction::FalsePositiveResume {
                pid: 7,
                add_to_whitelist: false,
                note: None,
            },
            false,
            dir,
            10,
            20,
        );
        let out = action_out_path(dir, 10, 20).display().to_string();
        assert_eq!(
            no_whitelist.args(),
            vec![
                "--action",
                "false_positive_resume",
                "--pid",
                "7",
                "--no-whitelist",
                "--out",
                out.as_str(),
            ]
        );
        // Terminate names the PID.
        let terminate = action_plan(
            &blackwall_core::ipc::UserAction::Terminate {
                pid: 99,
                group_id: Some(99),
            },
            false,
            dir,
            11,
            20,
        );
        assert_eq!(
            &terminate.args()[..4],
            ["--action", "terminate", "--pid", "99"]
        );
        // Host isolate carries its reason as `--note` and never a PID.
        let isolate = action_plan(
            &blackwall_core::ipc::UserAction::HostIsolate {
                reason: Some("tray: one-click host isolation".to_string()),
            },
            false,
            dir,
            12,
            20,
        );
        assert_eq!(
            &isolate.args()[..4],
            [
                "--action",
                "host_isolate",
                "--note",
                "tray: one-click host isolation"
            ]
        );
        assert!(!isolate.args().iter().any(|arg| arg == "--pid"));
        // Host unisolate is the bare command.
        let unisolate = action_plan(
            &blackwall_core::ipc::UserAction::HostUnisolate,
            false,
            dir,
            13,
            20,
        );
        assert_eq!(&unisolate.args()[..2], ["--action", "host_unisolate"]);
        assert!(unisolate.args().contains(&"--out".to_string()));
    }

    #[test]
    fn the_action_arguments_read_back_as_the_headless_options_parser() {
        // The elevated command line must be accepted by the same binary's `--action` parser.
        for action in [
            blackwall_core::ipc::UserAction::FalsePositiveResume {
                pid: 4242,
                add_to_whitelist: false,
                note: Some("note with space".to_string()),
            },
            blackwall_core::ipc::UserAction::Terminate {
                pid: 4242,
                group_id: Some(4242),
            },
            blackwall_core::ipc::UserAction::HostIsolate {
                reason: Some("why".to_string()),
            },
            blackwall_core::ipc::UserAction::HostUnisolate,
        ] {
            let args = action_args(&action, Path::new(r"C:\Temp\a.txt"));
            let parsed = crate::options::parse(args).expect("the child's own parser accepts it");
            assert_eq!(
                parsed.command,
                crate::options::Command::Action(action.clone()),
                "{action:?}"
            );
        }
    }

    #[test]
    fn an_action_report_is_read_into_the_outcome_the_ui_shows() {
        let accepted = parse_action_report(
            "action=false_positive_resume\npid=22412\naccepted=true\ndetail=resume:22412:ok unblock:22412:ok\n",
        );
        assert_eq!(
            accepted,
            ActionOutcome::Accepted {
                action: "false_positive_resume".to_string(),
                pid: Some(22412),
                detail: "resume:22412:ok unblock:22412:ok".to_string(),
            }
        );
        assert!(accepted.accepted());
        assert!(!accepted.is_failure());
        assert_eq!(
            accepted.message(),
            "false_positive_resume: resume:22412:ok unblock:22412:ok"
        );

        let refused =
            parse_action_report("action=host_isolate\naccepted=false\ndetail=elevation_required\n");
        assert_eq!(
            refused,
            ActionOutcome::Refused {
                action: "host_isolate".to_string(),
                detail: "elevation_required".to_string(),
            }
        );
        assert!(refused.message().contains("거부됨"));
        assert!(refused.message().contains("elevation_required"));
        assert!(!refused.accepted());

        let unconfirmed = parse_action_report(
            "action=terminate\naccepted=unknown\ndetail=service_replied_with_status_only\n",
        );
        assert!(unconfirmed.message().contains("서비스 응답 확인 불가"));

        assert!(parse_action_report("not a report").is_failure());
        assert!(parse_action_report("action=x\naccepted=maybe\n").is_failure());
    }

    #[test]
    fn a_declined_action_prompt_is_a_notice_not_a_failure() {
        assert!(ACTION_DECLINED_NOTICE.contains("취소"));
        assert!(ACTION_DECLINED_NOTICE.contains("보호 상태는 그대로"));
        let outcome = ActionOutcome::Declined;
        assert_eq!(outcome.message(), ACTION_DECLINED_NOTICE);
        assert!(!outcome.accepted());
        assert!(!outcome.is_failure());
        assert!(ACTION_STILL_RUNNING_NOTICE.contains("계속 진행"));
    }
}
