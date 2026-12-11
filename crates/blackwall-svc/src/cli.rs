//! Command-line parsing for `blackwall-svc`.
//!
//! The service is normally started by the Service Control Manager with no arguments
//! (`--service` is accepted for clarity), but development, E2E and CI runs use
//! `--console` together with an explicit watch folder and quarantine folder:
//!
//! ```text
//! blackwall-svc --console --watch-dir C:\BlackWallSandbox_CI --quarantine-dir C:\Temp\bwq
//!               --max-seconds 120 --log-file C:\Temp\bwq\svc.log --verbose
//! ```
//!
//! Parsing is deliberately tiny (no CLI framework) so the static footprint stays small.

use std::path::PathBuf;

/// Parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOptions {
    /// Run attached to the console instead of the SCM.
    pub console: bool,
    /// Explicit service dispatch (`--service`).
    pub service: bool,
    /// Directories to watch (repeatable).
    pub watch_dirs: Vec<PathBuf>,
    /// Quarantine root for dumps and incident reports.
    pub quarantine_dir: Option<PathBuf>,
    /// File that remembers the user's "false positive" allowlist decisions.
    pub allowlist_file: Option<PathBuf>,
    /// Directory holding the threat-intelligence database.
    pub intel_dir: Option<PathBuf>,
    /// Run as a decoy watchdog process (`--decoy`, spawned by the service).
    pub decoy: bool,
    /// Ordinal of the decoy, part of its executable name.
    pub decoy_id: u32,
    /// PID of the service that spawned this decoy; the decoy exits when it disappears.
    pub decoy_parent: u32,
    /// Keep decoy watchdogs alive and watch them (Phase 2 `KilledProcessCanary`).
    pub watchdog: bool,
    /// How many decoys to keep alive.
    pub watchdog_count: u32,
    /// Test harness only: directory `blackwall-sim` writes kill-attempt reports into.
    pub watchdog_report_dir: Option<PathBuf>,
    /// Consume `Microsoft-Windows-Kernel-Process` / `-File` ETW telemetry.
    pub etw: bool,
    /// Connect to the `blackwall_flt.sys` minifilter port when it is loaded.
    pub flt: bool,
    /// Hash and scan every started binary (off: only suspicious processes are scanned).
    pub scan_process_starts: bool,
    /// Deploy the four canonical decoys into every watch directory at start-up.
    pub deploy_canaries: bool,
    /// Stop after this many seconds (CI/E2E convenience).
    pub max_seconds: Option<u64>,
    /// Event poll interval.
    pub tick_ms: u64,
    /// Mirror the log into this file.
    pub log_file: Option<PathBuf>,
    /// Log every event, not only detections.
    pub verbose: bool,
    /// Upper bound for `fast_rw_dump.bin` per process.
    pub max_dump_mb: u64,
    /// Print usage and exit.
    pub help: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            console: false,
            service: false,
            watch_dirs: Vec::new(),
            quarantine_dir: None,
            allowlist_file: None,
            intel_dir: None,
            decoy: false,
            decoy_id: 1,
            decoy_parent: 0,
            watchdog: true,
            watchdog_count: crate::watchdog::DEFAULT_DECOYS,
            watchdog_report_dir: None,
            etw: true,
            flt: true,
            scan_process_starts: false,
            deploy_canaries: true,
            max_seconds: None,
            tick_ms: 50,
            log_file: None,
            verbose: false,
            max_dump_mb: 128,
            help: false,
        }
    }
}

/// Usage text shown by `--help` and on a parse error.
pub const USAGE: &str = "\
blackwall-svc - BlackWall defence service

USAGE:
    blackwall-svc --console --watch-dir <DIR> [--watch-dir <DIR> ...] [OPTIONS]
    blackwall-svc --service

OPTIONS:
    --console                Run in the foreground (development / E2E / CI).
    --service                Run under the Service Control Manager (default on Windows).
    --watch-dir <DIR>        Directory to protect. Repeatable.
    --quarantine-dir <DIR>   Where dumps, incident.json and key_candidates.json go.
    --allowlist-file <PATH>  File holding the user's false-positive allowlist entries.
    --intel-dir <DIR>        Directory for blackwall_intel.db (Bloom/SQLite IOCs).
    --no-canary              Do not deploy decoy files at start-up.
    --decoy                  Run as a decoy watchdog process (spawned by the service).
    --decoy-id <N>           Ordinal of this decoy (default 1).
    --decoy-parent <PID>     Service that owns this decoy; the decoy exits when it is gone.
    --no-watchdog            Do not keep decoy watchdog processes alive.
    --watchdog-count <N>     How many decoys to watch (default 1, max 4).
    --watchdog-report-dir <DIR>
                             TEST HARNESS ONLY: read simulated kill attempts from DIR.
    --no-etw                 Do not consume kernel ETW telemetry.
    --no-flt                 Do not connect to the blackwall_flt.sys minifilter port.
    --scan-process-starts    Hash and scan every process start (off by default).
    --max-seconds <N>        Stop cleanly after N seconds.
    --tick-ms <N>            Event poll interval in milliseconds (default 50).
    --log-file <PATH>        Append the service log to this file.
    --max-dump-mb <N>        Cap fast_rw_dump.bin at N MiB (default 128).
    --verbose                Log every observed file event.
    --help                   Show this message.

The service never terminates a process on its own: a critical score suspends the
process tree (NtSuspendProcess), blocks its outbound traffic (WFP) and writes a memory
dump plus decryptable key candidates into the quarantine directory.
";

impl CliOptions {
    /// `true` when at least one operation mode was requested.
    pub fn has_mode(&self) -> bool {
        self.console || self.service
    }
}

/// Parses `args` (without the program name).
pub fn parse<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut options = CliOptions::default();
    let mut iter = args.into_iter();

    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) => (flag.to_string(), Some(value.to_string())),
            None => (arg, None),
        };

        match flag.as_str() {
            "--console" => options.console = true,
            "--service" => options.service = true,
            "--help" | "-h" => options.help = true,
            "--no-canary" => options.deploy_canaries = false,
            "--decoy" => options.decoy = true,
            "--no-watchdog" => options.watchdog = false,
            "--no-etw" => options.etw = false,
            "--no-flt" => options.flt = false,
            "--scan-process-starts" => options.scan_process_starts = true,
            "--decoy-id" => {
                let value = parse_number(&flag, inline, &mut iter)?;
                options.decoy_id = u32::try_from(value).unwrap_or(u32::MAX);
            }
            "--decoy-parent" => {
                let value = parse_number(&flag, inline, &mut iter)?;
                options.decoy_parent = u32::try_from(value).unwrap_or(0);
            }
            "--watchdog-count" => {
                let value = parse_number(&flag, inline, &mut iter)?;
                options.watchdog_count = u32::try_from(value)
                    .unwrap_or(u32::MAX)
                    .min(crate::watchdog::MAX_DECOYS);
            }
            "--watchdog-report-dir" => {
                options.watchdog_report_dir =
                    Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--verbose" => options.verbose = true,
            "--watch-dir" => {
                options
                    .watch_dirs
                    .push(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--quarantine-dir" => {
                options.quarantine_dir = Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--allowlist-file" => {
                options.allowlist_file = Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--intel-dir" => {
                options.intel_dir = Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--log-file" => {
                options.log_file = Some(PathBuf::from(take_value(&flag, inline, &mut iter)?));
            }
            "--max-seconds" => {
                options.max_seconds = Some(parse_number(&flag, inline, &mut iter)?);
            }
            "--tick-ms" => {
                options.tick_ms = parse_number(&flag, inline, &mut iter)?.max(1);
            }
            "--max-dump-mb" => {
                options.max_dump_mb = parse_number(&flag, inline, &mut iter)?.max(1);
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

fn parse_number<I>(flag: &str, inline: Option<String>, iter: &mut I) -> Result<u64, String>
where
    I: Iterator<Item = String>,
{
    let raw = take_value(flag, inline, iter)?;
    raw.parse()
        .map_err(|_| format!("{flag} expects a non-negative number, got '{raw}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_args(args: &[&str]) -> Result<CliOptions, String> {
        parse(args.iter().map(|arg| arg.to_string()))
    }

    #[test]
    fn defaults_are_documented_values() {
        let options = parse_args(&[]).expect("parse");
        assert!(!options.console && !options.service);
        assert!(options.deploy_canaries);
        assert_eq!(options.tick_ms, 50);
        assert_eq!(options.max_dump_mb, 128);
        assert!(options.watch_dirs.is_empty());
    }

    #[test]
    fn console_mode_and_repeated_watch_dirs_are_parsed() {
        let options = parse_args(&[
            "--console",
            "--watch-dir",
            "C:\\BlackWallSandbox_CI",
            "--watch-dir",
            "C:\\BlackWallSandbox_CI\\Sub",
            "--quarantine-dir",
            "C:\\Temp\\bwq",
            "--max-seconds",
            "120",
            "--log-file",
            "C:\\Temp\\bwq\\svc.log",
            "--verbose",
            "--no-canary",
        ])
        .expect("parse");

        assert!(options.console && !options.service);
        assert_eq!(
            options.watch_dirs,
            vec![
                PathBuf::from("C:\\BlackWallSandbox_CI"),
                PathBuf::from("C:\\BlackWallSandbox_CI\\Sub")
            ]
        );
        assert_eq!(options.quarantine_dir, Some(PathBuf::from("C:\\Temp\\bwq")));
        assert_eq!(options.max_seconds, Some(120));
        assert_eq!(
            options.log_file,
            Some(PathBuf::from("C:\\Temp\\bwq\\svc.log"))
        );
        assert!(options.verbose);
        assert!(!options.deploy_canaries);
    }

    #[test]
    fn inline_values_are_accepted() {
        let options = parse_args(&[
            "--console",
            "--watch-dir=C:\\BlackWallSandbox",
            "--tick-ms=25",
        ])
        .expect("parse");
        assert_eq!(
            options.watch_dirs,
            vec![PathBuf::from("C:\\BlackWallSandbox")]
        );
        assert_eq!(options.tick_ms, 25);
    }

    #[test]
    fn unknown_flag_missing_value_and_bad_number_are_errors() {
        assert!(parse_args(&["--protect-the-world"]).is_err());
        assert!(parse_args(&["--watch-dir"]).is_err());
        assert!(parse_args(&["--max-seconds", "later"]).is_err());
    }

    #[test]
    fn allowlist_file_is_parsed() {
        let options = parse_args(&[
            "--console",
            "--watch-dir",
            "C:\\BlackWallSandbox",
            "--allowlist-file",
            "C:\\Temp\\bwq\\allowlist.json",
        ])
        .expect("parse");
        assert_eq!(
            options.allowlist_file,
            Some(PathBuf::from("C:\\Temp\\bwq\\allowlist.json"))
        );
        assert_eq!(CliOptions::default().allowlist_file, None);
    }

    #[test]
    fn intel_dir_is_parsed() {
        let options = parse_args(&[
            "--console",
            "--watch-dir",
            "C:\\BlackWallSandbox",
            "--intel-dir",
            "C:\\Temp\\bwq\\intel",
        ])
        .expect("parse");
        assert_eq!(
            options.intel_dir,
            Some(PathBuf::from("C:\\Temp\\bwq\\intel"))
        );
        assert_eq!(CliOptions::default().intel_dir, None);
    }

    #[test]
    fn mode_and_help_helpers() {
        assert!(!parse_args(&[]).expect("parse").has_mode());
        assert!(parse_args(&["--console"]).expect("parse").has_mode());
        assert!(parse_args(&["--service"]).expect("parse").has_mode());
        assert!(parse_args(&["--help"]).expect("parse").help);
    }

    #[test]
    fn phase_two_telemetry_flags_are_parsed() {
        let options = parse_args(&[
            "--console",
            "--watch-dir",
            "C:\\BlackWallSandbox",
            "--no-etw",
            "--no-watchdog",
            "--scan-process-starts",
            "--watchdog-count",
            "9",
        ])
        .expect("parse");
        assert!(!options.etw);
        assert!(!options.watchdog);
        assert!(options.scan_process_starts);
        // Clamped to the documented maximum.
        assert_eq!(options.watchdog_count, crate::watchdog::MAX_DECOYS);

        let decoy =
            parse_args(&["--decoy", "--decoy-id", "3", "--decoy-parent", "777"]).expect("parse");
        assert!(decoy.decoy);
        assert_eq!(decoy.decoy_id, 3);
        assert_eq!(decoy.decoy_parent, 777);

        let defaults = parse_args(&[]).expect("parse");
        assert!(defaults.etw && defaults.watchdog);
        assert_eq!(defaults.watchdog_count, crate::watchdog::DEFAULT_DECOYS);
        assert!(!defaults.scan_process_starts);
        assert!(defaults.watchdog_report_dir.is_none());
    }

    #[test]
    fn zero_values_are_clamped_where_a_zero_would_spin() {
        let options = parse_args(&["--tick-ms", "0", "--max-dump-mb", "0"]).expect("parse");
        assert_eq!(options.tick_ms, 1);
        assert_eq!(options.max_dump_mb, 1);
    }
}
