//! `blackwall-sim` — harmless ransomware behaviour simulator.
//!
//! It exists so the defence pipeline can be tested end to end without ever running
//! real malicious code (AGENTS.md safety guardrails):
//!
//! ```text
//! blackwall-sim --target-dir C:\BlackWallSandbox [--run-seconds 30] [--rewrites 12]
//! ```
//!
//! * `--target-dir` is mandatory and guarded by [`guard`]: roots, system folders and
//!   user document folders are refused, and the directory must be a declared sandbox.
//! * The scenario plants a dummy AES-256 key schedule in heap memory, overwrites the
//!   canary decoys in the sandbox with high-entropy bytes, then spins until it is
//!   suspended by `blackwall-svc`.
//! * Exit code `3` means "finished the whole scenario without ever being suspended";
//!   the CI smoke script treats that as a failure of the protection pipeline.
//!
//! Exit codes: `0` success (the process was resumed and asked to stop), `2` bad usage
//! or refused target directory, `3` never suspended, `4` file-system error.

// A binary crate: `GuardError::MissingTargetDir` documents the UI path where the flag is
// absent, and a few helpers are exercised by unit tests only.
#![allow(dead_code)]

mod guard;
mod scenario;
mod watchdog_scenario;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Exit code used when the scenario ran to completion without being frozen.
pub const EXIT_NOT_FROZEN: u8 = 3;
/// Exit code used for a file-system failure inside the sandbox.
pub const EXIT_IO: u8 = 4;
/// Exit code used for usage errors and refused target directories.
pub const EXIT_USAGE: u8 = 2;
/// Exit code used when the watchdog scenario found no decoy to attack.
pub const EXIT_NO_DECOY: u8 = 5;

/// Which harmless behaviour to simulate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    /// Plant a dummy key, overwrite the decoys, spin (scenario A~C).
    Encrypt,
    /// Kill one decoy watchdog and wait to be suspended (scenario D).
    Watchdog,
}

struct Options {
    target_dir: Option<PathBuf>,
    run_seconds: u64,
    rewrites: u32,
    scenario: Scenario,
    watchdog_registry: Option<PathBuf>,
    watchdog_report_dir: Option<PathBuf>,
    help: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            target_dir: None,
            run_seconds: 30,
            rewrites: 12,
            scenario: Scenario::Encrypt,
            watchdog_registry: None,
            watchdog_report_dir: None,
            help: false,
        }
    }
}

const USAGE: &str = "\
blackwall-sim - harmless ransomware behaviour simulator (BlackWall test harness)

USAGE:
    blackwall-sim --target-dir <SANDBOX> [OPTIONS]

OPTIONS:
    --target-dir <PATH>   Sandbox directory to attack. Required. The path must contain
                          'BlackWallSandbox' or hold a '.blackwall_sandbox' marker file;
                          drive roots, Windows/Program Files and user document folders
                          (Desktop, Documents, Downloads, ...) are refused.
    --run-seconds <N>     How long to keep running while waiting to be suspended
                          (default 30).
    --rewrites <N>        How many times each decoy is overwritten (default 12).
    --scenario <NAME>     encrypt (default) or watchdog.
                          watchdog: kill ONE decoy listed in the service's registry and wait
                          to be suspended (KilledProcessCanary test, scenario D).
    --watchdog-registry <PATH>
                          registry.json published by blackwall-svc. The watchdog scenario
                          refuses anything that is not a blackwall-wd-<n>.exe inside that
                          folder.
    --watchdog-report-dir <PATH>
                          Where the simulated kill attempt is reported for the service
                          (test channel; default: <registry folder>/watchdog-attempts).
    --help                Show this message.

The simulator plants a fixed dummy AES-256 key schedule in RAM, overwrites the canary
decoys inside the sandbox and never touches anything outside it. The watchdog scenario
kills only a decoy process it found in the service's registry. Exit code 5 means \"no decoy
was available to attack\".
";

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(message) => {
            eprintln!("[sim] FAILED: {message}");
            ExitCode::from(EXIT_IO)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let options = match parse(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("[sim] {message}");
            eprintln!();
            eprint!("{USAGE}");
            return Ok(ExitCode::from(EXIT_USAGE));
        }
    };

    if options.help {
        print!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let raw_target = match options.target_dir.clone() {
        Some(path) => path,
        None => {
            eprintln!("[sim] --target-dir is required; refusing to run without a sandbox.");
            eprintln!();
            eprint!("{USAGE}");
            return Ok(ExitCode::from(EXIT_USAGE));
        }
    };

    let target = match guard::validate(&raw_target) {
        Ok(path) => path,
        Err(err) => {
            eprintln!("[sim] REFUSED: {err}");
            return Ok(ExitCode::from(EXIT_USAGE));
        }
    };

    println!(
        "[sim] pid={} target={}",
        std::process::id(),
        target.display()
    );
    println!("[sim] guard: sandbox accepted (token/marker verified)");

    if options.scenario == Scenario::Watchdog {
        return run_watchdog_scenario(&options, &target);
    }

    // 1. Park the dummy key schedule in heap memory and keep it alive.
    let planted = scenario::PlantedKey::plant();
    println!(
        "[sim] phase=plant_key variant={} schedule_len={} buffer_bytes={}",
        blackwall_core::key_scanner::AesVariant::Aes256.name(),
        planted.schedule_len(),
        scenario::KEY_BUFFER_BYTES
    );
    println!(
        "[sim] expected_aes256_key_hex={}",
        scenario::to_hex(&scenario::SIM_AES256_KEY)
    );

    // 2. Describe the run for the harness and for dump triage.
    let specs = scenario::canary_targets(&target);
    let canary_names: Vec<String> = specs.iter().map(|spec| spec.file_name()).collect();
    let report = scenario::report(&target, canary_names, 9);
    let report_path = scenario::write_report(&target, &report).map_err(|err| {
        format!(
            "cannot write scenario description into {}: {err}",
            target.display()
        )
    })?;
    println!("[sim] scenario_file={}", report_path.display());

    // 3. Overwrite the decoys. The handles stay open for the rest of the run so a
    //    same-machine PID correlator can attribute the writes at any moment.
    let mut open_handles: Vec<std::fs::File> = Vec::new();
    let attack = scenario::run_attack(
        &target,
        &specs,
        options.rewrites,
        Duration::from_millis(250),
        &mut open_handles,
    )
    .map_err(|err| format!("sandbox write failed: {err}"))?;
    println!(
        "[sim] phase=attack writes={} modified={:?} locked_copy={:?} renamed={:?} open_handles={}",
        attack.writes,
        attack.modified,
        attack.locked_copy,
        attack.renamed,
        open_handles.len()
    );
    println!("[sim] socket_probe port=9 result={}", attack.socket_result);
    for target in &attack.recovery {
        println!(
            "[sim] encrypted_twin path={} mode={} bytes={} plaintext_sha256={}",
            target.encrypted_path, target.mode, target.container_bytes, target.plaintext_sha256
        );
    }

    // 4. Spin. If the service suspends us, this loop simply stops executing.
    let deadline = Instant::now() + Duration::from_secs(options.run_seconds);
    println!(
        "[sim] phase=spin deadline_s={} (waiting to be suspended)",
        options.run_seconds
    );
    scenario::spin_until(
        deadline,
        &planted,
        Some(Duration::from_millis(500)),
        &open_handles,
    );

    println!("[sim] NOT_FROZEN: the scenario finished without being suspended");
    Ok(ExitCode::from(EXIT_NOT_FROZEN))
}

/// Scenario D: kill one decoy watchdog, then wait to be frozen.
fn run_watchdog_scenario(options: &Options, target: &Path) -> Result<ExitCode, String> {
    let Some(registry) = options.watchdog_registry.clone() else {
        eprintln!("[sim] --watchdog-registry is required for --scenario watchdog");
        eprintln!();
        eprint!("{USAGE}");
        return Ok(ExitCode::from(EXIT_USAGE));
    };
    let report_dir = options.watchdog_report_dir.clone().unwrap_or_else(|| {
        registry
            .parent()
            .map(|parent| parent.join("watchdog-attempts"))
            .unwrap_or_else(|| target.join("watchdog-attempts"))
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);

    let mut stdout = std::io::stdout();
    let outcome = match watchdog_scenario::run(&registry, &report_dir, now, &mut stdout) {
        Ok(outcome) => outcome,
        Err(err) => {
            eprintln!("[sim] FAILED: {err}");
            return Ok(ExitCode::from(watchdog_scenario::exit_code_for(&err)));
        }
    };
    println!(
        "[sim] watchdog_scenario decoy_id={} decoy_pid={} report={}",
        outcome.decoy.id,
        outcome.decoy.pid,
        outcome.report_path.display()
    );

    watchdog_scenario::wait_to_be_frozen(options.run_seconds, &mut stdout)?;
    println!("[sim] NOT_FROZEN: the watchdog scenario finished without being suspended");
    Ok(ExitCode::from(EXIT_NOT_FROZEN))
}

fn parse<I>(args: I) -> Result<Options, String>
where
    I: IntoIterator<Item = String>,
{
    let mut options = Options::default();
    let mut iter = args.into_iter();

    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) => (flag.to_string(), Some(value.to_string())),
            None => (arg, None),
        };

        match flag.as_str() {
            "--help" | "-h" => options.help = true,
            "--target-dir" => {
                let value = take_value(&flag, inline, &mut iter)?;
                options.target_dir = Some(PathBuf::from(value));
            }
            "--run-seconds" => {
                let value = take_value(&flag, inline, &mut iter)?;
                options.run_seconds = value
                    .parse()
                    .map_err(|_| format!("--run-seconds expects a number, got '{value}'"))?;
            }
            "--rewrites" => {
                let value = take_value(&flag, inline, &mut iter)?;
                options.rewrites = value
                    .parse()
                    .map_err(|_| format!("--rewrites expects a number, got '{value}'"))?;
            }
            "--scenario" => {
                let value = take_value(&flag, inline, &mut iter)?;
                options.scenario = match value.to_ascii_lowercase().as_str() {
                    "encrypt" | "canary" => Scenario::Encrypt,
                    "watchdog" | "decoy" => Scenario::Watchdog,
                    other => return Err(format!("unknown scenario '{other}' (encrypt, watchdog)")),
                };
            }
            "--watchdog-registry" => {
                options.watchdog_registry =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--watchdog-report-dir" => {
                options.watchdog_report_dir =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    Ok(options)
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
    fn missing_target_dir_is_allowed_at_parse_time_but_not_at_run_time() {
        let options = parse_args(&[]).expect("parse");
        assert!(options.target_dir.is_none());
        assert_eq!(options.run_seconds, 30);
        assert!(!options.help);
    }

    #[test]
    fn target_dir_and_limits_are_parsed() {
        let options = parse_args(&[
            "--target-dir",
            "C:\\BlackWallSandbox",
            "--run-seconds",
            "5",
            "--rewrites",
            "2",
        ])
        .expect("parse");
        assert_eq!(
            options.target_dir,
            Some(PathBuf::from("C:\\BlackWallSandbox"))
        );
        assert_eq!(options.run_seconds, 5);
        assert_eq!(options.rewrites, 2);
    }

    #[test]
    fn inline_values_are_accepted() {
        let options =
            parse_args(&["--target-dir=C:\\BlackWallSandbox", "--run-seconds=7"]).expect("parse");
        assert_eq!(
            options.target_dir,
            Some(PathBuf::from("C:\\BlackWallSandbox"))
        );
        assert_eq!(options.run_seconds, 7);
    }

    #[test]
    fn unknown_flag_and_missing_value_are_errors() {
        assert!(parse_args(&["--encrypt-everything"]).is_err());
        assert!(parse_args(&["--target-dir"]).is_err());
        assert!(parse_args(&["--run-seconds", "soon"]).is_err());
    }

    #[test]
    fn the_watchdog_scenario_is_parsed() {
        let options = parse_args(&[
            "--target-dir",
            "C:\\BlackWallSandbox_CI",
            "--scenario",
            "watchdog",
            "--watchdog-registry",
            "C:\\bwq\\watchdogs\\registry.json",
            "--watchdog-report-dir",
            "C:\\bwq\\watchdog-attempts",
        ])
        .expect("parse");
        assert_eq!(options.scenario, Scenario::Watchdog);
        assert_eq!(
            options.watchdog_registry,
            Some(PathBuf::from("C:\\bwq\\watchdogs\\registry.json"))
        );
        assert_eq!(
            options.watchdog_report_dir,
            Some(PathBuf::from("C:\\bwq\\watchdog-attempts"))
        );
        assert!(parse_args(&["--scenario", "encrypt"]).is_ok());
        assert!(parse_args(&["--scenario", "encrypt-everything"]).is_err());
        assert_eq!(Options::default().scenario, Scenario::Encrypt);
    }

    #[test]
    fn help_is_recognized() {
        assert!(parse_args(&["--help"]).expect("parse").help);
    }
}
