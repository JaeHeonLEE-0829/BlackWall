//! Command line for `blackwall-tray`.
//!
//! Normal use is no arguments at all: the process shows the notification-area icon and
//! exits when the user picks `[종료]`.
//!
//! The same binary also carries a headless client, which is how the Windows CI smoke test
//! exercises the IPC round trip (and how a user can check the service without a mouse):
//!
//! ```text
//! blackwall-tray.exe --status                          # print the status snapshot as JSON
//! blackwall-tray.exe --print-menu                      # dump the context menu model
//! blackwall-tray.exe --print-dashboard                 # dump the dashboard view model (3 tabs)
//! blackwall-tray.exe --dashboard [--tab overview|recover|doctor]   # the window, in this process
//! blackwall-tray.exe --print-recover <DIR> [--scan-dir <DIR>] [--on-conflict rename|skip|overwrite]
//! blackwall-tray.exe --print-doctor
//! blackwall-tray.exe --elevation-plan                  # does a repair need UAC here?
//! blackwall-tray.exe --doctor-from-out <PATH>          # read an elevated run's report
//! blackwall-tray.exe --action false-positive-resume --pid 4242
//! blackwall-tray.exe --action terminate --pid 4242
//! blackwall-tray.exe --action host-isolate | host-unisolate
//! blackwall-tray.exe --instance-status                # does a tray already hold this session?
//! blackwall-tray.exe --instance-hold 3000             # hold the lock for 3 s, then exit
//! ```

use std::path::PathBuf;

use blackwall_core::ipc::UserAction;
use blackwall_core::recover::ConflictPolicy;

use crate::dashboard::Tab;
use crate::pipe_client::PipeChoice;

/// What the process should do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Show the tray icon and run the Win32 message loop.
    Tray,
    /// Print the service status snapshot as JSON and exit.
    Status,
    /// Measure status round trips from inside this process (`--status-latency`).
    ///
    /// The Windows smoke test uses it to prove that a held silent pipe client does not delay
    /// the tray's reads: `--status` would include a process start, which is not the thing being
    /// measured (hardening wave 14).
    StatusLatency {
        /// How many reads to take (clamped to 1..=50).
        repeat: u32,
    },
    /// Send one user action and print its result.
    Action(UserAction),
    /// Print the context menu model (live state when the service answers).
    PrintMenu,
    /// Run the dashboard window in this process and exit when it closes
    /// (`--dashboard [--tab <ID>]`).
    ///
    /// This is the child the tray starts for `[보호 상태 열기]`: the OpenGL driver's memory is
    /// only returned when its process exits, so the window never lives in the tray (#27).
    Dashboard(Tab),
    /// Show the pending alert as a toast in this process (`--toast`; the tray's child).
    Toast,
    /// Print the on-demand dashboard view model as text (no window).
    PrintDashboard,
    /// Run the recovery wizard's dry run and print its view model (`--print-recover <DIR>`).
    PrintRecover {
        /// Incident folder holding `key_candidates.json`.
        incident: PathBuf,
        /// Folder holding the encrypted files (`--scan-dir`, optional).
        scan: Option<PathBuf>,
        /// Collision policy the dry run would use (`--on-conflict`, default `rename`).
        on_conflict: ConflictPolicy,
    },
    /// Run `--doctor --no-repair` and print its view model (`--print-doctor`).
    PrintDoctor,
    /// Build a support bundle and print the doctor tab as the window shows it afterwards
    /// (`--print-support-bundle`).
    ///
    /// The `[지원 번들 내보내기]` button is one press in the window; this is the same press
    /// without a window: the same child command (`blackwall-svc --support-bundle <DIR> --json`),
    /// the same result folded into the same view model. The Windows smoke test drives it
    /// because a UAC-free CI runner cannot click a button, and because a bundle that exists
    /// only when somebody has a desktop session is a bundle support never receives
    /// (hardening wave 18).
    PrintSupportBundle,
    /// Print the privilege decision for a rescan and for a repair (`--elevation-plan`).
    ///
    /// Read-only and side-effect free: it says whether a repair would go through UAC on this
    /// machine and where its `--out` document would be written. The Windows smoke test
    /// asserts that decision against the token the runner actually holds, which is the one
    /// part of the elevation path that can be proven without answering a UAC prompt
    /// (hardening wave 13).
    ElevationPlan,
    /// Read the report an elevated `--doctor --out` run left and print its view model
    /// (`--doctor-from-out <PATH>`). Same link and size guard as the live path.
    DoctorFromOut(PathBuf),
    /// Observe the live state once and print the notifications it would raise (`--print-notify`).
    PrintNotify,
    /// Print the program-update state the service wrote (`--print-app-update`).
    ///
    /// Read-only and network-free: it reads `%ProgramData%\BlackWall\app_update.json` and the
    /// policy file, says whether a balloon is due, and exits. The Windows smoke test drives it
    /// because the tray's balloon needs a notification area that a CI runner does not have.
    PrintAppUpdate,
    /// Change the program-update policy through the elevated one-shot (`--app-update-policy`).
    SetAppUpdatePolicy(blackwall_core::upgrade::AppUpdatePolicy),
    /// With `--print-app-update`: read the state from this data directory instead of
    /// `%ProgramData%\BlackWall` (the Windows smoke test points it at a sandbox).
    PrintAppUpdateFrom(std::path::PathBuf),
    /// Print the scripted notification sequence with its rate-limiting decisions
    /// (`--notify-selftest`; deterministic, so the smoke test can assert it).
    NotifySelftest,
    /// Print the scripted tray ↔ service reconnection sequence (`--reconnect-selftest`).
    ReconnectSelftest,
    /// Print the scripted shell-restart (`TaskbarCreated`) recovery sequence
    /// (`--taskbar-selftest`).
    ///
    /// The Windows smoke test cannot restart `explorer.exe` inside a job, so the decision
    /// table — re-add, fold, deferred, storm, balloon repair — is exercised with fixed
    /// timestamps and this output is asserted instead (hardening wave 10).
    TaskbarSelftest,
    /// Print the scripted proof that an installer's `WM_CLOSE` reaches the tray loop
    /// (`--close-selftest`, hardening wave 11).
    ///
    /// The MSI cannot be installed inside a CI job, so what is proven is the part that made
    /// every upgrade wait ten seconds and then kill the tray: the process now answers a close
    /// message by asking its loop to exit (instead of letting the window be destroyed while
    /// the process keeps running).
    CloseSelftest,
    /// Report whether a tray already runs in this session and release the probe lock at once.
    InstanceStatus,
    /// Hold the single-instance lock for N milliseconds, then exit (harness only).
    InstanceHold(u64),
    /// Remove one path's approval from the allowlist (`--allowlist-remove <IMAGE>`).
    ///
    /// The same decision the dashboard's `[허용 목록에서 제거]` button takes: elevated through
    /// `ShellExecuteExW runas` when this process is not elevated, direct when it is, and the
    /// answer read back from a `--out` file either way. Headless so the Windows smoke test can
    /// exercise the real command, the real quoting and the real document on a runner whose
    /// token happens to be elevated (hardening wave 14).
    AllowlistRemove(PathBuf),
    /// Print usage.
    Help,
}

/// Parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Selected command.
    pub command: Command,
    /// Write the report here instead of stdout (`--out <PATH>`).
    ///
    /// A tool started from the tray has no console to redirect, and a caller that waits for a
    /// report should not have to own the child's stdout pipe: with `--out` the file is the
    /// report and stdout stays empty (KH-054).
    pub out: Option<PathBuf>,
    /// Which IPC lane `--status` / `--status-latency` talk to (`--pipe`, wave 16).
    ///
    /// `Auto` is what the tray uses: the reserved control lane first. `main` and `control`
    /// exist so the Windows smoke can measure one lane at a time — a measurement that does not
    /// say which pipe answered cannot tell "the flood missed" from "the lane held".
    pub pipe: PipeChoice,
}

/// Usage text.
pub const USAGE: &str = "\
blackwall-tray - BlackWall system tray UI

USAGE:
    blackwall-tray                       Show the tray icon (default)
    blackwall-tray --status              Print the service status as JSON
    blackwall-tray --status-latency [--repeat N] [--pipe auto|control|main]
                                         Measure N status round trips (default 5)
    blackwall-tray --print-menu          Print the context menu the user would see
    blackwall-tray --print-dashboard     Print the dashboard view model (no window)
    blackwall-tray --dashboard [--tab overview|recover|doctor]
                                         Open the dashboard window in this process (what the
                                         tray starts as a child); exits when the window closes
    blackwall-tray --toast               Show the pending alert as a toast (the tray's child)
    blackwall-tray --print-recover <DIR> [--scan-dir <DIR>] [--on-conflict rename|skip|overwrite]
                                         Run the recovery dry run and print its view model
    blackwall-tray --print-doctor        Run --doctor and print its view model
    blackwall-tray --print-support-bundle
                                         Build a support bundle and print where it went
    blackwall-tray --elevation-plan      Print whether a repair needs UAC, and where it writes
    blackwall-tray --doctor-from-out <P> Print the view model of an elevated --doctor --out file
    blackwall-tray --allowlist-remove <P> Drop PATH's approval from allowlist.json (UAC when needed)
    blackwall-tray --print-notify        Print the balloon notifications this moment would raise
    blackwall-tray --print-app-update    Print the program-update state and policy (no network)
    blackwall-tray --app-update-policy P Set the program-update policy (off|notify|auto) via UAC
    blackwall-tray --notify-selftest     Print the scripted notification sequence (rate limiting)
    blackwall-tray --reconnect-selftest  Print the scripted service reconnect sequence
    blackwall-tray --taskbar-selftest    Print the scripted shell-restart recovery sequence
    blackwall-tray --close-selftest      Prove an installer's WM_CLOSE stops the tray loop
    blackwall-tray --action <NAME> [--pid <N>] [--no-whitelist] [--note <TEXT>]
    blackwall-tray --instance-status     Report whether a tray already runs in this session
    blackwall-tray --instance-hold <MS>  Hold the single-instance lock for MS milliseconds
    blackwall-tray <COMMAND> --out <PATH>
    blackwall-tray --help

    --out <PATH>             Write the report to PATH instead of stdout (any command).
    --pipe <LANE>            With --status/--status-latency: which pipe to read
                             (auto = reserved control lane first, then the shared lane).
    --on-conflict <POLICY>   With --print-recover: what a taken plaintext name means
                             (rename, skip, overwrite; default rename).

ACTIONS:
    false-positive-resume   Resume a frozen process, lift its WFP block and allowlist it
    terminate               Terminate a frozen process (explicit decision only)
    host-isolate            Isolate the host (loopback and DHCP stay permitted)
    host-unisolate          Lift host-wide isolation

Control actions require an administrator (elevated) token; the service refuses them from
a standard user. Status and --print-menu are read-only.
";

/// Parses `args` (without the program name).
pub fn parse<I>(args: I) -> Result<Options, String>
where
    I: IntoIterator<Item = String>,
{
    let mut command: Option<Command> = None;
    let mut action_name: Option<String> = None;
    let mut pid: Option<u32> = None;
    let mut note: Option<String> = None;
    let mut add_to_whitelist = true;
    let mut help = false;
    let mut recover_dir: Option<PathBuf> = None;
    let mut scan_dir: Option<PathBuf> = None;
    let mut on_conflict: Option<ConflictPolicy> = None;
    let mut print_doctor = false;
    let mut out: Option<PathBuf> = None;
    let mut pipe: Option<PipeChoice> = None;
    let mut repeat: Option<u32> = None;
    let mut tab: Option<Tab> = None;
    let mut iter = args.into_iter();

    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) => (flag.to_string(), Some(value.to_string())),
            None => (arg, None),
        };

        match flag.as_str() {
            "--help" | "-h" => help = true,
            "--status" => set_once(&mut command, Command::Status, &flag)?,
            "--status-latency" => {
                set_once(
                    &mut command,
                    Command::StatusLatency {
                        repeat: DEFAULT_LATENCY_REPEAT,
                    },
                    &flag,
                )?;
            }
            "--repeat" => {
                let value = take_value(&flag, inline, &mut iter)?;
                let parsed = value
                    .parse::<u32>()
                    .map_err(|_| format!("--repeat expects a count, got '{value}'"))?;
                repeat = Some(parsed);
            }
            "--pipe" => {
                let value = take_value(&flag, inline, &mut iter)?;
                let parsed = PipeChoice::parse(&value).ok_or_else(|| {
                    format!("--pipe expects auto, control or main, got '{value}'")
                })?;
                pipe = Some(parsed);
            }
            "--print-menu" => set_once(&mut command, Command::PrintMenu, &flag)?,
            "--print-dashboard" => set_once(&mut command, Command::PrintDashboard, &flag)?,
            "--dashboard" => set_once(&mut command, Command::Dashboard(Tab::Overview), &flag)?,
            "--toast" => set_once(&mut command, Command::Toast, &flag)?,
            "--tab" => {
                let value = take_value(&flag, inline, &mut iter)?;
                tab = Some(Tab::from_id(&value).ok_or_else(|| {
                    format!("--tab expects overview, recover or doctor, got '{value}'")
                })?);
            }
            "--print-doctor" => print_doctor = true,
            "--print-support-bundle" => set_once(&mut command, Command::PrintSupportBundle, &flag)?,
            "--elevation-plan" => set_once(&mut command, Command::ElevationPlan, &flag)?,
            "--doctor-from-out" => {
                let value = take_value(&flag, inline, &mut iter)?;
                if value.trim().is_empty() {
                    return Err("--doctor-from-out expects a file path".to_string());
                }
                set_once(
                    &mut command,
                    Command::DoctorFromOut(PathBuf::from(value)),
                    &flag,
                )?;
            }
            "--print-notify" => set_once(&mut command, Command::PrintNotify, &flag)?,
            "--print-app-update" => match command.take() {
                // Order-independent with `--app-update-data-dir`.
                None => command = Some(Command::PrintAppUpdate),
                Some(Command::PrintAppUpdateFrom(path)) => {
                    command = Some(Command::PrintAppUpdateFrom(path))
                }
                Some(_) => {
                    return Err(format!("{flag} cannot be combined with another command"));
                }
            },
            "--app-update-data-dir" => {
                // Modifies the read command rather than being one: it exists so a test (or a
                // support engineer) can point `--print-app-update` at a sandbox instead of
                // %ProgramData%\BlackWall.
                let path = std::path::PathBuf::from(take_value(&flag, inline, &mut iter)?);
                match command.take() {
                    None | Some(Command::PrintAppUpdate) => {
                        command = Some(Command::PrintAppUpdateFrom(path))
                    }
                    Some(_) => {
                        return Err(format!("{flag} only goes with --print-app-update"));
                    }
                }
            }
            "--app-update-policy" => {
                let value = take_value(&flag, inline, &mut iter)?;
                let policy =
                    blackwall_core::upgrade::AppUpdatePolicy::parse(&value).ok_or_else(|| {
                        format!("--app-update-policy expects off | notify | auto (got '{value}')")
                    })?;
                set_once(&mut command, Command::SetAppUpdatePolicy(policy), &flag)?;
            }
            "--notify-selftest" => set_once(&mut command, Command::NotifySelftest, &flag)?,
            "--reconnect-selftest" => set_once(&mut command, Command::ReconnectSelftest, &flag)?,
            "--taskbar-selftest" => set_once(&mut command, Command::TaskbarSelftest, &flag)?,
            "--close-selftest" => set_once(&mut command, Command::CloseSelftest, &flag)?,
            "--instance-status" => set_once(&mut command, Command::InstanceStatus, &flag)?,
            "--allowlist-remove" => {
                let value = take_value(&flag, inline, &mut iter)?;
                if value.trim().is_empty() {
                    return Err("--allowlist-remove expects an image path".to_string());
                }
                set_once(
                    &mut command,
                    Command::AllowlistRemove(PathBuf::from(value)),
                    &flag,
                )?;
            }
            "--instance-hold" => {
                let value = take_value(&flag, inline, &mut iter)?;
                let millis = value
                    .parse::<u64>()
                    .map_err(|_| format!("--instance-hold expects milliseconds, got '{value}'"))?;
                // Clamped: a harness that asks for an hour must not hold the icon's lock.
                set_once(
                    &mut command,
                    Command::InstanceHold(millis.min(60_000)),
                    &flag,
                )?;
            }
            "--print-recover" => {
                if recover_dir.is_some() {
                    return Err("--print-recover takes one directory".to_string());
                }
                recover_dir = Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--scan-dir" => {
                scan_dir = Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--on-conflict" => {
                let value = take_value(&flag, inline, &mut iter)?;
                on_conflict = Some(ConflictPolicy::parse(&value).ok_or_else(|| {
                    format!(
                        "--on-conflict expects one of {} (got '{value}')",
                        ConflictPolicy::CHOICES
                    )
                })?);
            }
            "--action" => {
                let value = take_value(&flag, inline, &mut iter)?;
                action_name = Some(value);
            }
            "--pid" => {
                let value = take_value(&flag, inline, &mut iter)?;
                let parsed = value
                    .parse::<u32>()
                    .map_err(|_| format!("--pid expects a process id, got '{value}'"))?;
                if parsed == 0 {
                    return Err("--pid expects a process id greater than 0".to_string());
                }
                pid = Some(parsed);
            }
            "--note" => {
                note = Some(take_value(&flag, inline, &mut iter)?);
            }
            "--out" => {
                let value = take_value(&flag, inline, &mut iter)?;
                if value.trim().is_empty() {
                    return Err("--out expects a file path".to_string());
                }
                out = Some(PathBuf::from(value));
            }
            "--no-whitelist" => add_to_whitelist = false,
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    if help {
        return Ok(Options {
            command: Command::Help,
            out: None,
            pipe: PipeChoice::Auto,
        });
    }

    // The two tab payloads are their own commands: they start a child process, so they are
    // not folded into `--print-dashboard` (a read-only dump must stay read-only).
    if recover_dir.is_some() || scan_dir.is_some() || print_doctor || on_conflict.is_some() {
        if command.is_some() || action_name.is_some() {
            return Err(
                "--print-recover/--print-doctor cannot be combined with another command"
                    .to_string(),
            );
        }
        return match (recover_dir, print_doctor) {
            (Some(incident), false) => Ok(Options {
                command: Command::PrintRecover {
                    incident,
                    scan: scan_dir,
                    on_conflict: on_conflict.unwrap_or_default(),
                },
                out,
                pipe: PipeChoice::Auto,
            }),
            (None, true) if scan_dir.is_none() && on_conflict.is_none() => Ok(Options {
                command: Command::PrintDoctor,
                out,
                pipe: PipeChoice::Auto,
            }),
            (None, true) if on_conflict.is_some() => {
                Err("--on-conflict only applies to --print-recover".to_string())
            }
            (None, true) => Err("--scan-dir only applies to --print-recover".to_string()),
            (None, false) if on_conflict.is_some() => {
                Err("--on-conflict needs --print-recover".to_string())
            }
            (None, false) => Err("--scan-dir needs --print-recover".to_string()),
            (Some(_), true) => Err("--print-recover and --print-doctor are exclusive".to_string()),
        };
    }

    let command = match (command, action_name) {
        (Some(_), Some(_)) => {
            return Err(
                "choose one of --status, --print-menu, --print-dashboard or --action".to_string(),
            )
        }
        (Some(command), None) => command,
        (None, Some(name)) => Command::Action(build_action(&name, pid, note, add_to_whitelist)?),
        (None, None) => {
            if pid.is_some() || note.is_some() || !add_to_whitelist {
                return Err("--pid/--note/--no-whitelist need --action".to_string());
            }
            Command::Tray
        }
    };

    let command = apply_repeat(command, repeat)?;
    let command = match (command, tab) {
        (Command::Dashboard(_), Some(tab)) => Command::Dashboard(tab),
        (_, Some(_)) => return Err("--tab only applies to --dashboard".to_string()),
        (command, None) => command,
    };
    let pipe = apply_pipe(command.clone(), pipe)?;
    Ok(Options { command, out, pipe })
}

/// Folds `--pipe` into the command it belongs to.
///
/// Only the two read commands that open the pipe take it. Every other command either opens
/// no pipe (usage, selftests) or is a user action, which must go through the same lane the
/// tray uses — a diagnostic flag that could move an `[오탐: 재개]` to a lane of the caller's
/// choosing would be a way to bypass a busy control lane, however harmless it looks.
fn apply_pipe(command: Command, pipe: Option<PipeChoice>) -> Result<PipeChoice, String> {
    match (command, pipe) {
        (Command::Status, Some(choice)) | (Command::StatusLatency { .. }, Some(choice)) => {
            Ok(choice)
        }
        (_, Some(_)) => Err("--pipe only applies to --status and --status-latency".to_string()),
        (_, None) => Ok(PipeChoice::Auto),
    }
}

/// Default number of reads a `--status-latency` probe takes.
pub const DEFAULT_LATENCY_REPEAT: u32 = 5;

/// Folds `--repeat` into the command it belongs to.
fn apply_repeat(command: Command, repeat: Option<u32>) -> Result<Command, String> {
    match (command, repeat) {
        (Command::StatusLatency { .. }, Some(count)) => Ok(Command::StatusLatency {
            repeat: count.clamp(1, 50),
        }),
        (Command::StatusLatency { repeat }, None) => Ok(Command::StatusLatency { repeat }),
        (_, Some(_)) => Err("--repeat only applies to --status-latency".to_string()),
        (command, None) => Ok(command),
    }
}

fn set_once(command: &mut Option<Command>, value: Command, flag: &str) -> Result<(), String> {
    if command.is_some() {
        return Err(format!("{flag} cannot be combined with another command"));
    }
    *command = Some(value);
    Ok(())
}

fn build_action(
    name: &str,
    pid: Option<u32>,
    note: Option<String>,
    add_to_whitelist: bool,
) -> Result<UserAction, String> {
    match name {
        "false-positive-resume" | "false_positive_resume" => {
            let pid = pid.ok_or_else(|| "--action false-positive-resume needs --pid".to_string())?;
            Ok(UserAction::FalsePositiveResume {
                pid,
                add_to_whitelist,
                note,
            })
        }
        "terminate" => {
            let pid = pid.ok_or_else(|| "--action terminate needs --pid".to_string())?;
            Ok(UserAction::Terminate {
                pid,
                group_id: Some(u64::from(pid)),
            })
        }
        "host-isolate" | "host_isolate" => {
            reject_pid(pid, name)?;
            Ok(UserAction::HostIsolate { reason: note })
        }
        "host-unisolate" | "host_unisolate" => {
            reject_pid(pid, name)?;
            Ok(UserAction::HostUnisolate)
        }
        other => Err(format!(
            "unknown action '{other}' (false-positive-resume, terminate, host-isolate, host-unisolate)"
        )),
    }
}

fn reject_pid(pid: Option<u32>, name: &str) -> Result<(), String> {
    if pid.is_some() {
        return Err(format!("--pid does not apply to --action {name}"));
    }
    Ok(())
}

fn take_value<I>(flag: &str, inline: Option<String>, iter: &mut I) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    match inline {
        Some(value) if !value.is_empty() => Ok(value),
        Some(_) => Err(format!("{flag} expects a value")),
        None => iter.next().ok_or_else(|| format!("{flag} expects a value")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_args(args: &[&str]) -> Result<Options, String> {
        parse(args.iter().map(|arg| arg.to_string()))
    }

    #[test]
    fn no_arguments_starts_the_tray() {
        assert_eq!(parse_args(&[]).expect("parse").command, Command::Tray);
    }

    #[test]
    fn status_and_print_menu_are_recognized() {
        assert_eq!(
            parse_args(&["--status"]).expect("parse").command,
            Command::Status
        );
        assert_eq!(
            parse_args(&["--print-menu"]).expect("parse").command,
            Command::PrintMenu
        );
        assert_eq!(
            parse_args(&["--print-dashboard"]).expect("parse").command,
            Command::PrintDashboard
        );
    }

    #[test]
    fn false_positive_resume_defaults_to_whitelisting() {
        let options = parse_args(&[
            "--action",
            "false-positive-resume",
            "--pid",
            "4242",
            "--note",
            "signed backup agent",
        ])
        .expect("parse");

        assert_eq!(
            options.command,
            Command::Action(UserAction::FalsePositiveResume {
                pid: 4242,
                add_to_whitelist: true,
                note: Some("signed backup agent".to_string()),
            })
        );
    }

    #[test]
    fn whitelisting_can_be_turned_off() {
        let options = parse_args(&[
            "--action=false-positive-resume",
            "--pid=7",
            "--no-whitelist",
        ])
        .expect("parse");
        assert_eq!(
            options.command,
            Command::Action(UserAction::FalsePositiveResume {
                pid: 7,
                add_to_whitelist: false,
                note: None,
            })
        );
    }

    #[test]
    fn terminate_carries_the_group_id() {
        let options = parse_args(&["--action", "terminate", "--pid", "9"]).expect("parse");
        assert_eq!(
            options.command,
            Command::Action(UserAction::Terminate {
                pid: 9,
                group_id: Some(9),
            })
        );
    }

    #[test]
    fn host_actions_are_parsed_and_reject_a_pid() {
        assert_eq!(
            parse_args(&["--action", "host-isolate"])
                .expect("parse")
                .command,
            Command::Action(UserAction::HostIsolate { reason: None })
        );
        assert_eq!(
            parse_args(&["--action", "host-unisolate"])
                .expect("parse")
                .command,
            Command::Action(UserAction::HostUnisolate)
        );
        assert!(parse_args(&["--action", "host-isolate", "--pid", "4"]).is_err());
    }

    #[test]
    fn missing_or_invalid_arguments_are_errors() {
        assert!(parse_args(&["--action", "false-positive-resume"]).is_err());
        assert!(parse_args(&["--action", "terminate"]).is_err());
        assert!(parse_args(&["--action", "encrypt"]).is_err());
        assert!(parse_args(&["--action", "terminate", "--pid", "0"]).is_err());
        assert!(parse_args(&["--action", "terminate", "--pid", "abc"]).is_err());
        assert!(parse_args(&["--status", "--print-menu"]).is_err());
        assert!(parse_args(&["--status", "--action", "host-unisolate"]).is_err());
        assert!(parse_args(&["--pid", "4"]).is_err());
        assert!(parse_args(&["--watch-everything"]).is_err());
        assert!(parse_args(&["--action"]).is_err());
    }

    #[test]
    fn the_dashboard_window_command_is_parsed_with_its_tab() {
        assert_eq!(
            parse_args(&["--dashboard"]).expect("parse").command,
            Command::Dashboard(Tab::Overview)
        );
        // What the tray spawns must parse back to the tab it asked for (#27).
        for tab in Tab::ALL {
            assert_eq!(
                parse_args(&crate::dashboard::child_args(tab))
                    .expect("parse")
                    .command,
                Command::Dashboard(tab)
            );
        }
        assert_eq!(
            parse_args(&["--tab=doctor", "--dashboard"])
                .expect("parse")
                .command,
            Command::Dashboard(Tab::Doctor)
        );
        assert!(parse_args(&["--dashboard", "--tab", "settings"]).is_err());
        assert!(parse_args(&["--dashboard", "--tab"]).is_err());
        assert!(parse_args(&["--tab", "doctor"]).is_err(), "not a tray flag");
        assert!(parse_args(&["--status", "--tab", "doctor"]).is_err());
        assert!(parse_args(&["--dashboard", "--print-dashboard"]).is_err());
    }

    #[test]
    fn the_dashboard_tab_dumps_are_parsed() {
        assert_eq!(
            parse_args(&["--print-doctor"]).expect("parse").command,
            Command::PrintDoctor
        );
        assert_eq!(
            parse_args(&[
                "--print-recover",
                "C:\\ProgramData\\BlackWall\\Quarantine\\inc_1",
                "--scan-dir",
                "C:\\Users\\me\\Documents",
            ])
            .expect("parse")
            .command,
            Command::PrintRecover {
                incident: PathBuf::from("C:\\ProgramData\\BlackWall\\Quarantine\\inc_1"),
                scan: Some(PathBuf::from("C:\\Users\\me\\Documents")),
                on_conflict: ConflictPolicy::Rename,
            }
        );
        assert_eq!(
            parse_args(&["--print-recover=C:\\q\\inc_1"])
                .expect("parse")
                .command,
            Command::PrintRecover {
                incident: PathBuf::from("C:\\q\\inc_1"),
                scan: None,
                on_conflict: ConflictPolicy::Rename,
            }
        );
    }

    #[test]
    fn the_print_recover_policy_is_parsed_and_kept_where_it_belongs() {
        // `--on-conflict` exists on the tray only for `--print-recover`: it is the flag the
        // Windows smoke test uses to prove that the wizard's radio group reaches the service.
        match parse_args(&["--print-recover", r"C:\q\inc_1", "--on-conflict", "skip"])
            .expect("parse")
            .command
        {
            Command::PrintRecover { on_conflict, .. } => {
                assert_eq!(on_conflict, ConflictPolicy::Skip)
            }
            other => panic!("unexpected command: {other:?}"),
        }
        match parse_args(&["--print-recover", r"C:\q\inc_1", "--on-conflict=OverWrite"])
            .expect("parse")
            .command
        {
            Command::PrintRecover { on_conflict, .. } => {
                assert_eq!(on_conflict, ConflictPolicy::Overwrite)
            }
            other => panic!("unexpected command: {other:?}"),
        }
        // The default stays the safe policy.
        match parse_args(&["--print-recover", r"C:\q\inc_1"])
            .expect("parse")
            .command
        {
            Command::PrintRecover { on_conflict, .. } => {
                assert_eq!(on_conflict, ConflictPolicy::Rename)
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // A typo is refused with the list of answers instead of silently becoming `rename`.
        let err = parse_args(&["--print-recover", r"C:\q\inc_1", "--on-conflict", "keep"])
            .expect_err("an unknown policy is a usage error");
        assert!(err.contains("skip, rename, overwrite"), "{err}");
        assert!(parse_args(&["--on-conflict", "skip"]).is_err());
        assert!(parse_args(&["--print-doctor", "--on-conflict", "skip"]).is_err());
    }

    #[test]
    fn the_tab_dumps_refuse_ambiguous_command_lines() {
        assert!(parse_args(&["--print-doctor", "--print-menu"]).is_err());
        assert!(parse_args(&["--print-recover", "C:\\q", "--print-dashboard"]).is_err());
        assert!(parse_args(&["--print-recover", "C:\\q", "--print-doctor"]).is_err());
        assert!(parse_args(&["--scan-dir", "C:\\q"]).is_err());
        assert!(parse_args(&["--print-doctor", "--scan-dir", "C:\\q"]).is_err());
        assert!(
            parse_args(&["--print-recover"]).is_err(),
            "needs a directory"
        );
    }

    #[test]
    fn the_support_bundle_dump_is_its_own_command() {
        // Hardening wave 18: the `[지원 번들 내보내기]` button, pressable without a window.
        let options = parse_args(&["--print-support-bundle"]).expect("parse");
        assert_eq!(options.command, Command::PrintSupportBundle);
        assert!(parse_args(&["--print-support-bundle", "--print-doctor"]).is_err());
        assert!(parse_args(&["--print-support-bundle", "--print-menu"]).is_err());
        // The report can still be written to a file, like every other headless command.
        let options = parse_args(&["--print-support-bundle", "--out", "C:\\Temp\\bundle.txt"])
            .expect("parse");
        assert_eq!(options.out, Some(PathBuf::from("C:\\Temp\\bundle.txt")));
    }

    #[test]
    fn a_report_can_be_written_to_a_file() {
        let options =
            parse_args(&["--print-dashboard", "--out", "C:\\Temp\\dash.txt"]).expect("parse");
        assert_eq!(options.command, Command::PrintDashboard);
        assert_eq!(options.out, Some(PathBuf::from("C:\\Temp\\dash.txt")));

        let absent = parse_args(&["--status"]).expect("parse");
        assert_eq!(absent.out, None, "stdout stays the default");

        assert!(parse_args(&["--status", "--out"]).is_err(), "needs a path");
        assert!(parse_args(&["--status", "--out", "  "]).is_err());
        assert!(parse_args(&["--help", "--out", "x"]).is_ok());
    }

    #[test]
    fn the_program_update_dumps_are_parsed_in_either_order() {
        assert_eq!(
            parse_args(&["--print-app-update"]).expect("parse").command,
            Command::PrintAppUpdate
        );
        let with_dir = parse_args(&["--print-app-update", "--app-update-data-dir", "/tmp/bw"])
            .expect("parse")
            .command;
        assert_eq!(
            with_dir,
            Command::PrintAppUpdateFrom(std::path::PathBuf::from("/tmp/bw"))
        );
        // ...and the other way round.
        let reversed = parse_args(&["--app-update-data-dir", "/tmp/bw", "--print-app-update"])
            .expect("parse")
            .command;
        assert_eq!(
            reversed,
            Command::PrintAppUpdateFrom(std::path::PathBuf::from("/tmp/bw"))
        );
        assert!(parse_args(&["--app-update-data-dir", "/tmp/bw", "--print-menu"]).is_err());
        assert_eq!(
            parse_args(&["--app-update-policy", "auto"])
                .expect("parse")
                .command,
            Command::SetAppUpdatePolicy(blackwall_core::upgrade::AppUpdatePolicy::Auto)
        );
        assert!(parse_args(&["--app-update-policy", "sometimes"]).is_err());
    }

    #[test]
    fn the_notification_dumps_are_parsed_and_exclusive() {
        assert_eq!(
            parse_args(&["--print-notify"]).expect("parse").command,
            Command::PrintNotify
        );
        assert_eq!(
            parse_args(&["--notify-selftest"]).expect("parse").command,
            Command::NotifySelftest
        );
        assert_eq!(
            parse_args(&["--reconnect-selftest"])
                .expect("parse")
                .command,
            Command::ReconnectSelftest
        );
        assert!(parse_args(&["--reconnect-selftest", "--print-menu"]).is_err());
        assert!(parse_args(&["--notify-selftest", "--print-menu"]).is_err());
        assert!(parse_args(&["--print-notify", "--print-doctor"]).is_err());
    }

    #[test]
    fn the_instance_probe_modes_are_parsed() {
        let status = parse_args(&["--instance-status"]).expect("parse");
        assert_eq!(status.command, Command::InstanceStatus);
        assert!(status.out.is_none());

        let hold = parse_args(&["--instance-hold", "2500"]).expect("parse");
        assert_eq!(hold.command, Command::InstanceHold(2500));

        let clamped = parse_args(&["--instance-hold", "999999999"]).expect("parse");
        assert_eq!(clamped.command, Command::InstanceHold(60_000));

        assert!(parse_args(&["--instance-hold", "soon"]).is_err());
        assert!(parse_args(&["--instance-hold", "--instance-status"]).is_err());
    }

    #[test]
    fn help_wins_over_everything() {
        assert_eq!(
            parse_args(&["--status", "--help"]).expect("parse").command,
            Command::Help
        );
        assert!(!USAGE.is_empty());
    }

    #[test]
    fn the_latency_probe_is_parsed_with_its_repeat_count() {
        let default = parse(["--status-latency".to_string()]).expect("parse");
        assert_eq!(
            default.command,
            Command::StatusLatency {
                repeat: DEFAULT_LATENCY_REPEAT
            }
        );
        let explicit = parse([
            "--status-latency".to_string(),
            "--repeat".to_string(),
            "12".to_string(),
        ])
        .expect("parse");
        assert_eq!(explicit.command, Command::StatusLatency { repeat: 12 });
        // A harness that asks for a thousand reads must not hold the tray for a minute.
        let clamped = parse([
            "--status-latency".to_string(),
            "--repeat".to_string(),
            "0".to_string(),
        ])
        .expect("parse");
        assert_eq!(clamped.command, Command::StatusLatency { repeat: 1 });
        let too_many = parse([
            "--status-latency".to_string(),
            "--repeat".to_string(),
            "5000".to_string(),
        ])
        .expect("parse");
        assert_eq!(too_many.command, Command::StatusLatency { repeat: 50 });
        // `--repeat` belongs to the probe and nowhere else.
        assert!(parse([
            "--status".to_string(),
            "--repeat".to_string(),
            "3".to_string()
        ])
        .is_err());
        assert!(parse([
            "--status-latency".to_string(),
            "--repeat".to_string(),
            "many".to_string()
        ])
        .is_err());
    }

    #[test]
    fn the_pipe_lane_flag_is_parsed_for_the_two_read_commands_only() {
        // Hardening wave 16: which lane a read uses is a diagnostic choice, spelled the same
        // way as `--repeat` and refused everywhere it could change a decision.
        let latency = parse([
            "--status-latency".to_string(),
            "--pipe".to_string(),
            "main".to_string(),
        ])
        .expect("parse");
        assert_eq!(latency.pipe, PipeChoice::Main);

        let status = parse(["--status".to_string(), "--pipe=control".to_string()]).expect("parse");
        assert_eq!(status.pipe, PipeChoice::Control);

        // The default is the lane the tray itself uses.
        let default = parse(["--status".to_string()]).expect("parse");
        assert_eq!(default.pipe, PipeChoice::Auto);

        assert!(parse([
            "--status".to_string(),
            "--pipe".to_string(),
            "both".to_string()
        ])
        .is_err());
        // A user action must go through the same lane the tray uses: a flag that could move
        // `[오탐: 재개]` to a lane of the caller's choosing is not a diagnostic.
        assert!(parse([
            "--action".to_string(),
            "host-unisolate".to_string(),
            "--pipe".to_string(),
            "main".to_string()
        ])
        .is_err());
        assert!(parse([
            "--print-menu".to_string(),
            "--pipe".to_string(),
            "control".to_string()
        ])
        .is_err());
    }

    #[test]
    fn a_headless_allowlist_removal_takes_exactly_one_path() {
        let parsed = parse([
            "--allowlist-remove".to_string(),
            r"C:\Apps\agent.exe".to_string(),
        ])
        .expect("parse");
        assert_eq!(
            parsed.command,
            Command::AllowlistRemove(PathBuf::from(r"C:\Apps\agent.exe"))
        );
        assert!(parse(["--allowlist-remove".to_string()]).is_err());
        // One command at a time: the removal starts a child process of its own.
        assert!(parse([
            "--allowlist-remove".to_string(),
            r"C:\Apps\agent.exe".to_string(),
            "--status".to_string()
        ])
        .is_err());
    }
}
