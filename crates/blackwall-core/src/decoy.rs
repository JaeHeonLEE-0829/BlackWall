//! Decoy watchdog on-disk records shared by the service and the test harness.
//!
//! The service spawns lightweight decoy "watchdog" processes (the `KilledProcessCanary`
//! pattern, TDD 3.1). Two facts have to survive a process boundary:
//!
//! 1. **Which decoys exist right now** — the simulator (and a human debugging with
//!    `--print-decoys`) must be able to see them, otherwise it cannot simulate a kill
//!    attempt without touching a real system process. [`RegistryFile`] is that list.
//! 2. **Which process tried to kill one** — in production the suspect comes from ETW
//!    `ProcessStart` history, but a test harness has no attacker to observe. The simulator
//!    therefore writes a [`KillAttemptReport`] into a directory the service only reads when
//!    it was explicitly started with `--watchdog-report-dir` (a test-only flag).
//!
//! The schema is deliberately tiny and versioned, written atomically (`tmp` → rename) so a
//! crash never leaves a half-written file behind.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// Current schema version written by [`write_registry`] / [`write_kill_report`].
pub const DECOY_SCHEMA_VERSION: u32 = 1;

/// One decoy watchdog process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyRecord {
    /// Ordinal of this decoy (1-based, part of its executable name).
    pub id: u32,
    /// PID of the running decoy.
    pub pid: u32,
    /// Absolute path of the decoy executable.
    pub image: String,
}

/// The list of decoys the service currently keeps alive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryFile {
    /// Schema version, for forward compatibility.
    pub version: u32,
    /// When the file was written (Unix epoch milliseconds).
    pub generated_at_ms: u64,
    /// Live decoys.
    pub decoys: Vec<DecoyRecord>,
}

/// A reported kill attempt against a decoy (written by the simulator's test channel).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillAttemptReport {
    /// Schema version.
    pub version: u32,
    /// Process that performed the simulated kill.
    pub killer_pid: u32,
    /// Decoy that was killed.
    pub decoy_pid: u32,
    /// When the kill was issued (Unix epoch milliseconds).
    pub at_ms: u64,
}

impl KillAttemptReport {
    /// Builds a report with the current schema version.
    pub fn new(killer_pid: u32, decoy_pid: u32, at_ms: u64) -> Self {
        Self {
            version: DECOY_SCHEMA_VERSION,
            killer_pid,
            decoy_pid,
            at_ms,
        }
    }
}

/// Why a decoy stopped, as the service recorded it.
///
/// The decoy exists to notice a *killer*, and Windows never says who called
/// `TerminateProcess`. What the service can read is how the process ended (issue #7), and that
/// is what this record keeps: a code of its own, a start-up failure, a crash, or an ordinary
/// exit code that points at another process. `--doctor` and the VM test read this file instead
/// of parsing the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyExitRecord {
    /// Ordinal of the decoy that ended.
    pub decoy_id: u32,
    /// PID it had.
    pub decoy_pid: u32,
    /// Windows exit code (`0xC0000135` is stored as `3221225781`), when it could be read.
    pub exit_code: Option<u32>,
    /// How long the decoy lived (milliseconds).
    pub uptime_ms: u64,
    /// `self_exit`, `start_failed`, `crashed`, `terminated` or `unknown`.
    pub kind: String,
    /// Human-readable cause, e.g. `STATUS_DLL_NOT_FOUND`.
    pub detail: String,
    /// When the death was observed (Unix epoch milliseconds).
    pub at_ms: u64,
    /// The process the service named as the killer, when it named one.
    pub suspected_pid: Option<u32>,
}

/// The decoy watchdog's own state (`watchdogs\health.json`).
///
/// The registry says *which* decoys run; this file says how the watchdog is doing: how many
/// replacements were made, how often a decoy ended without anybody killing it, and whether
/// the restart loop was suspended because the decoy cannot run on this host (issue #7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyHealthFile {
    /// Schema version, for forward compatibility.
    pub version: u32,
    /// When the file was written (Unix epoch milliseconds).
    pub updated_at_ms: u64,
    /// How many decoys the service keeps alive when all is well.
    pub target: u32,
    /// Live decoys at this moment.
    pub decoys: Vec<DecoyRecord>,
    /// Deaths that pointed at nobody, in a row.
    pub consecutive_failures: u32,
    /// The replacement loop is suspended (the breaker tripped); retries are minutes apart.
    pub suspended: bool,
    /// When the next replacement may start (Unix epoch milliseconds).
    pub next_restart_at_ms: Option<u64>,
    /// Replacements started since the service came up.
    pub restarts: u64,
    /// Decoys another process was named for killing.
    pub kills: u64,
    /// Decoys that ended on their own (start failure, self-exit, crash).
    pub ends: u64,
    /// The most recent death.
    pub last_exit: Option<DecoyExitRecord>,
}

/// Writes the decoy registry atomically.
pub fn write_registry(
    path: &Path,
    decoys: &[DecoyRecord],
    generated_at_ms: u64,
) -> Result<(), String> {
    let file = RegistryFile {
        version: DECOY_SCHEMA_VERSION,
        generated_at_ms,
        decoys: decoys.to_vec(),
    };
    write_json_atomically(path, &file)
}

/// Reads the decoy registry. A missing file is an empty list, not an error: the service may
/// not have started its watchdogs yet.
pub fn read_registry(path: &Path) -> Result<Vec<DecoyRecord>, String> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    // Read through `robust`: a byte-order mark or UTF-16 output from PowerShell must not turn
    // a perfectly good registry into "corrupt", because the doctor's repair path would then
    // move it aside and reset the decoy list.
    let artifact = crate::robust::read_artifact_text(path).map_err(|err| {
        format!(
            "{}: {}",
            path.display(),
            crate::robust::describe_io_error(&err)
        )
    })?;
    let value = crate::robust::parse_json(&artifact.text)
        .map_err(|problem| format!("{}: {}", path.display(), problem.describe()))?;
    let file: RegistryFile =
        serde_json::from_value(value).map_err(|err| format!("{}: {err}", path.display()))?;
    Ok(file.decoys)
}

/// Writes the watchdog health file atomically.
pub fn write_health(path: &Path, health: &DecoyHealthFile) -> Result<(), String> {
    write_json_atomically(path, health)
}

/// Reads the watchdog health file. Missing is `Ok(None)`: a service that never ran its
/// watchdogs (or an older build) has nothing to say, and that is not an error.
pub fn read_health(path: &Path) -> Result<Option<DecoyHealthFile>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let artifact = crate::robust::read_artifact_text(path).map_err(|err| {
        format!(
            "{}: {}",
            path.display(),
            crate::robust::describe_io_error(&err)
        )
    })?;
    let value = crate::robust::parse_json(&artifact.text)
        .map_err(|problem| format!("{}: {}", path.display(), problem.describe()))?;
    let health: DecoyHealthFile =
        serde_json::from_value(value).map_err(|err| format!("{}: {err}", path.display()))?;
    if health.version != DECOY_SCHEMA_VERSION {
        return Err(format!(
            "{}: unsupported health version {}",
            path.display(),
            health.version
        ));
    }
    Ok(Some(health))
}

/// Writes a kill-attempt report atomically.
pub fn write_kill_report(path: &Path, report: &KillAttemptReport) -> Result<(), String> {
    write_json_atomically(path, report)
}

/// Reads one kill-attempt report.
pub fn read_kill_report(path: &Path) -> Result<KillAttemptReport, String> {
    let bytes = std::fs::read(path).map_err(|err| format!("{}: {err}", path.display()))?;
    let report: KillAttemptReport =
        serde_json::from_slice(&bytes).map_err(|err| format!("{}: {err}", path.display()))?;
    if report.version != DECOY_SCHEMA_VERSION {
        return Err(format!(
            "{}: unsupported report version {}",
            path.display(),
            report.version
        ));
    }
    Ok(report)
}

/// `true` when `image` looks like one of our decoy executables.
///
/// The simulator refuses to kill anything that is not listed in the registry, and the
/// service refuses to adopt a handle for anything outside its own decoy directory; both use
/// this check as the last line of defence before a `TerminateProcess` call.
pub fn is_decoy_image(image: &Path) -> bool {
    // Split on both separators: this crate is also tested on Linux, where `\` is a
    // perfectly ordinary character in a file name, so `Path::file_name` would return the
    // whole Windows path.
    let text = image.to_string_lossy();
    let name = text
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    name.starts_with("blackwall-wd") && name.ends_with(".exe")
}

/// Writes JSON through a temporary that belongs to this writer, then renames it into place.
///
/// Hardening wave 17: the temporary used to be `<file>.json.tmp`, a name every writer of the
/// same file shared. The watchdog report and the registry are written by the service, while
/// the tray and the smoke harness read and (on a test channel) write the same folder; a shared
/// temporary lets one writer truncate another's half-written body and the second rename then
/// install it. [`blackwall_core::atomic::replace`] gives each writer its own name.
fn write_json_atomically<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|err| format!("serialise: {err}"))?;
    crate::atomic::replace(path, &bytes).map_err(|err| format!("{}: {err}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_decoy_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// Names of temporaries and lock directories left in `dir` (an empty list is the goal).
    fn leftovers(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp") || name.ends_with(".lock"))
            .collect()
    }

    #[test]
    fn a_registry_round_trips() {
        let dir = temp_dir("registry");
        let path = dir.join("watchdogs").join("registry.json");
        let decoys = vec![
            DecoyRecord {
                id: 1,
                pid: 4242,
                image: r"C:\ProgramData\BlackWall\watchdogs\blackwall-wd-1.exe".to_string(),
            },
            DecoyRecord {
                id: 2,
                pid: 4243,
                image: r"C:\ProgramData\BlackWall\watchdogs\blackwall-wd-2.exe".to_string(),
            },
        ];
        write_registry(&path, &decoys, 1_000).expect("write");
        assert!(path.is_file());
        assert!(leftovers(&dir).is_empty(), "no temporary is left behind");
        assert_eq!(read_registry(&path).expect("read"), decoys);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_missing_registry_is_an_empty_list() {
        let dir = temp_dir("missing");
        assert!(read_registry(&dir.join("nothing.json"))
            .expect("missing file is fine")
            .is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_corrupt_registry_is_an_error() {
        let dir = temp_dir("corrupt");
        let path = dir.join("registry.json");
        std::fs::write(&path, b"{ not json").expect("write");
        assert!(read_registry(&path).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_kill_report_round_trips_and_rejects_unknown_versions() {
        let dir = temp_dir("report");
        let path = dir.join("attempts").join("4242.json");
        let report = KillAttemptReport::new(4242, 5150, 9_000);
        write_kill_report(&path, &report).expect("write");
        assert_eq!(read_kill_report(&path).expect("read"), report);

        let mut broken = report.clone();
        broken.version = 99;
        write_kill_report(&path, &broken).expect("write");
        assert!(read_kill_report(&path).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_health_file_round_trips_and_a_missing_one_is_none() {
        let dir = temp_dir("health");
        let path = dir.join("watchdogs").join("health.json");
        assert_eq!(read_health(&path).expect("missing is fine"), None);

        let health = DecoyHealthFile {
            version: DECOY_SCHEMA_VERSION,
            updated_at_ms: 7_000,
            target: 1,
            decoys: Vec::new(),
            consecutive_failures: 5,
            suspended: true,
            next_restart_at_ms: Some(607_000),
            restarts: 4,
            kills: 0,
            ends: 5,
            last_exit: Some(DecoyExitRecord {
                decoy_id: 1,
                decoy_pid: 4242,
                exit_code: Some(0xC000_0135),
                uptime_ms: 12,
                kind: "start_failed".to_string(),
                detail: "STATUS_DLL_NOT_FOUND".to_string(),
                at_ms: 6_900,
                suspected_pid: None,
            }),
        };
        write_health(&path, &health).expect("write");
        assert!(leftovers(&dir).is_empty(), "no temporary is left behind");
        assert_eq!(read_health(&path).expect("read"), Some(health));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_unknown_health_version_is_refused() {
        let dir = temp_dir("health_version");
        let path = dir.join("health.json");
        std::fs::write(
            &path,
            br#"{"version":99,"updated_at_ms":0,"target":1,"decoys":[],"consecutive_failures":0,"suspended":false,"next_restart_at_ms":null,"restarts":0,"kills":0,"ends":0,"last_exit":null}"#,
        )
        .expect("write");
        assert!(read_health(&path).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn only_watchdog_executables_are_recognised() {
        assert!(is_decoy_image(Path::new(
            r"C:\ProgramData\BlackWall\watchdogs\blackwall-wd-1.exe"
        )));
        assert!(is_decoy_image(Path::new("BLACKWALL-WD-3.EXE")));
        assert!(!is_decoy_image(Path::new("blackwall-svc.exe")));
        assert!(!is_decoy_image(Path::new(
            r"C:\Windows\System32\taskkill.exe"
        )));
        assert!(!is_decoy_image(Path::new("blackwall-wd-1.exe.bak")));
    }

    #[test]
    fn a_bom_does_not_turn_the_registry_into_corruption() {
        let dir = std::env::temp_dir().join(format!(
            "bw_decoy_bom_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("registry.json");
        write_registry(&path, &[], 11).expect("write");
        let bytes = std::fs::read(&path).expect("read");

        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(&bytes);
        std::fs::write(&path, bom).expect("write");
        assert!(
            read_registry(&path).is_ok(),
            "a BOM-prefixed registry still reads"
        );

        std::fs::write(&path, b"{not json").expect("write");
        assert!(read_registry(&path).is_err(), "real damage is still damage");
        std::fs::remove_dir_all(&dir).ok();
    }
}
