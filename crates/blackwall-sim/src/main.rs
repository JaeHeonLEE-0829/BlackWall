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

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Exit code used when the scenario ran to completion without being frozen.
pub const EXIT_NOT_FROZEN: u8 = 3;
/// Exit code used for a file-system failure inside the sandbox.
pub const EXIT_IO: u8 = 4;
/// Exit code used for usage errors and refused target directories.
pub const EXIT_USAGE: u8 = 2;

struct Options {
    target_dir: Option<PathBuf>,
    run_seconds: u64,
    rewrites: u32,
    help: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            target_dir: None,
            run_seconds: 30,
            rewrites: 12,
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
    --help                Show this message.

The simulator plants a fixed dummy AES-256 key schedule in RAM, overwrites the canary
decoys inside the sandbox and never touches anything outside it.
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

    let raw_target = match options.target_dir {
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
    let report = scenario::report(canary_names, 9);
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
    fn help_is_recognized() {
        assert!(parse_args(&["--help"]).expect("parse").help);
    }
}
