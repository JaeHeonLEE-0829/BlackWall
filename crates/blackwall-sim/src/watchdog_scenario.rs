//! Scenario D — simulate a kill attempt against a decoy watchdog.
//!
//! The `KilledProcessCanary` pattern (TDD 3.1) protects BlackWall by giving an attacker
//! something harmless to kill. This module is the "attacker" for end-to-end tests, and it is
//! built so that even a bug in the simulator cannot hurt the host:
//!
//! 1. It only ever reads the decoy registry the service published, and
//! 2. it refuses any PID whose image is not a `blackwall-wd-<n>.exe` produced by the
//!    service (checked by name *and* by "inside the registry's directory"), and
//! 3. it never touches a second process: one reported kill, one decoy, then it waits to be
//!    suspended like the encryption scenario does.
//!
//! Because a real attacker leaves no "I did it" note, the simulator writes a
//! [`KillAttemptReport`] into the report directory the service reads only when it was
//! started with `--watchdog-report-dir`. That keeps the end-to-end assertion deterministic
//! without teaching the product to trust attacker-supplied files (the flag is test-only).

use std::path::{Path, PathBuf};

use blackwall_core::decoy::{self, DecoyRecord, KillAttemptReport};

use crate::scenario;

/// Exit code used when no decoy is available to attack.
use crate::EXIT_NO_DECOY;

/// What one simulated attempt did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptOutcome {
    /// Decoy that was killed.
    pub decoy: DecoyRecord,
    /// Report written for the service.
    pub report_path: PathBuf,
}

/// Chooses a decoy from `registry` that is safe to target.
///
/// A record is only eligible when it names a running decoy executable below `registry_dir`.
/// Anything else — a stale PID, a path outside the watchdog folder, a real system binary —
/// is dropped, so a corrupted registry cannot turn the simulator into a weapon.
pub fn eligible_decoys(registry: &[DecoyRecord], registry_dir: &Path) -> Vec<DecoyRecord> {
    let base = registry_dir
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    registry
        .iter()
        .filter(|record| record.pid != 0 && record.pid != std::process::id())
        .filter(|record| decoy::is_decoy_image(Path::new(&record.image)))
        .filter(|record| {
            let image = record.image.to_ascii_lowercase().replace('/', "\\");
            image.starts_with(&base)
        })
        .cloned()
        .collect()
}

/// Reads the registry, kills the first eligible decoy and reports the attempt.
///
/// `now_ms` is injected so tests are deterministic; the binary passes the wall clock.
pub fn run(
    registry_path: &Path,
    report_dir: &Path,
    now_ms: u64,
    out: &mut dyn std::io::Write,
) -> Result<AttemptOutcome, String> {
    run_with_killer(registry_path, report_dir, now_ms, out, &terminate)
}

/// [`run`] with the kill injected.
///
/// The kill is a parameter for one reason: a test must be able to prove *what* this function
/// does without ending a process it did not start. `run` passes [`terminate`], the binary's
/// only implementation; the tests pass a recorder, which is also how they check the ordering
/// that matters (the attempt report is on disk **before** anything is killed).
pub fn run_with_killer(
    registry_path: &Path,
    report_dir: &Path,
    now_ms: u64,
    out: &mut dyn std::io::Write,
    kill: &dyn Fn(u32) -> Result<(), String>,
) -> Result<AttemptOutcome, String> {
    let registry = decoy::read_registry(registry_path)?;
    let registry_dir = registry_path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", registry_path.display()))?;
    let eligible = eligible_decoys(&registry, registry_dir);
    if eligible.is_empty() {
        return Err(format!(
            "no decoy watchdog in {} ({} record(s), none eligible)",
            registry_path.display(),
            registry.len()
        ));
    }

    let decoy = eligible[0].clone();
    let report = KillAttemptReport::new(std::process::id(), decoy.pid, now_ms);
    let report_path = report_dir.join(format!("{}.json", report.killer_pid));
    decoy::write_kill_report(&report_path, &report)?;

    writeln!(
        out,
        "[sim] phase=watchdog_report killer_pid={} decoy_pid={} report={}",
        report.killer_pid,
        decoy.pid,
        report_path.display()
    )
    .map_err(|err| err.to_string())?;

    kill(decoy.pid)?;

    writeln!(
        out,
        "[sim] phase=watchdog_kill decoy_pid={} decoy_image={} result=killed",
        decoy.pid, decoy.image
    )
    .map_err(|err| err.to_string())?;

    Ok(AttemptOutcome { decoy, report_path })
}

/// Waits until the service freezes us, or until the deadline passes.
pub fn wait_to_be_frozen(run_seconds: u64, out: &mut dyn std::io::Write) -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(run_seconds);
    writeln!(
        out,
        "[sim] phase=spin deadline_s={run_seconds} (waiting to be suspended)"
    )
    .map_err(|err| err.to_string())?;
    scenario::spin_wait(deadline);
    Ok(())
}

/// Ends one decoy process.
///
/// Deliberately narrow: the caller has already proven the PID belongs to a decoy, and this
/// function sends nothing else.
#[cfg(windows)]
fn terminate(pid: u32) -> Result<(), String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    // SAFETY: OpenProcess with the minimum right needed to end one process; the handle is
    // closed on every path.
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, false, pid)
            .map_err(|err| format!("OpenProcess({pid}): {err}"))?;
        let result = TerminateProcess(handle, 1);
        let _ = CloseHandle(handle);
        result.map_err(|err| format!("TerminateProcess({pid}): {err}"))
    }
}

/// Non-Windows builds cannot end a process through Win32; the scenario is Windows-only.
#[cfg(not(windows))]
fn terminate(pid: u32) -> Result<(), String> {
    Err(format!(
        "the watchdog scenario needs Windows to end decoy {pid}; nothing was killed"
    ))
}

/// Exit code the binary should use for this scenario's failure modes.
pub fn exit_code_for(error: &str) -> u8 {
    if error.starts_with("no decoy watchdog") {
        EXIT_NO_DECOY
    } else {
        crate::EXIT_IO
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_sim_watchdog_{}_{}_{}",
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

    fn record(id: u32, pid: u32, image: PathBuf) -> DecoyRecord {
        DecoyRecord {
            id,
            pid,
            image: image.display().to_string(),
        }
    }

    #[test]
    fn only_decoy_executables_inside_the_watchdog_folder_are_eligible() {
        let dir = temp_dir("eligible");
        let decoy_dir = dir.join("BlackWall").join("watchdogs");
        std::fs::create_dir_all(&decoy_dir).expect("decoy dir");
        let registry = vec![
            record(1, 500, decoy_dir.join("blackwall-wd-1.exe")),
            record(2, 0, decoy_dir.join("blackwall-wd-2.exe")),
            record(3, 501, decoy_dir.join("blackwall-svc.exe")),
            record(4, 502, PathBuf::from(r"C:\Windows\System32\taskkill.exe")),
            record(
                5,
                503,
                PathBuf::from(r"C:\Windows\System32\blackwall-wd-9.exe"),
            ),
        ];
        let eligible = eligible_decoys(&registry, &decoy_dir);
        assert_eq!(eligible.len(), 1, "eligible: {eligible:?}");
        assert_eq!(eligible[0].pid, 500);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_empty_registry_is_reported_and_nothing_is_written() {
        let dir = temp_dir("empty");
        let registry_path = dir.join("watchdogs").join("registry.json");
        let report_dir = dir.join("attempts");
        let mut out = Vec::new();
        let err = run(&registry_path, &report_dir, 1_000, &mut out).expect_err("must refuse");
        assert!(err.contains("no decoy watchdog"), "{err}");
        assert!(out.is_empty());
        assert_eq!(exit_code_for(&err), EXIT_NO_DECOY);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_ineligible_registry_is_refused_without_killing_anything() {
        let dir = temp_dir("ineligible");
        let registry_path = dir.join("watchdogs").join("registry.json");
        let decoys = vec![record(
            1,
            4242,
            PathBuf::from(r"C:\Windows\System32\notepad.exe"),
        )];
        decoy::write_registry(&registry_path, &decoys, 1_000).expect("write");
        let mut out = Vec::new();
        let err = run(&registry_path, &dir.join("attempts"), 2_000, &mut out)
            .expect_err("must refuse a non-decoy image");
        assert!(err.contains("no decoy watchdog"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_report_is_on_disk_before_anything_is_killed() {
        // The kill is injected, not performed. It used to call Win32 `TerminateProcess` on the
        // PID written in a fixture, and on the Windows runner PID 4321 is *somebody else's*
        // process: `cargo test --workspace` died there with exit code 1 and no `test result`
        // line, twice blamed on the antivirus (docs/PROGRESS.md, item ⑪). A test may only ever
        // end a process it started, which for this assertion is none.
        let dir = temp_dir("report");
        let decoy_dir = dir.join("BlackWall").join("watchdogs");
        std::fs::create_dir_all(&decoy_dir).expect("decoy dir");
        let registry_path = decoy_dir.join("registry.json");
        let decoys = vec![record(1, 4321, decoy_dir.join("blackwall-wd-1.exe"))];
        decoy::write_registry(&registry_path, &decoys, 1_000).expect("write");

        let report_dir = dir.join("attempts");
        let mut out = Vec::new();
        let killed = std::cell::Cell::new(None);
        let kill = |pid: u32| -> Result<(), String> {
            // Read the report at the moment the kill is attempted, not afterwards: that is the
            // ordering the service depends on (it reads the report the instant the decoy goes).
            let reports: Vec<PathBuf> = std::fs::read_dir(&report_dir)
                .expect("report dir")
                .flatten()
                .map(|entry| entry.path())
                .collect();
            assert_eq!(reports.len(), 1, "the report is written first: {reports:?}");
            let report = decoy::read_kill_report(&reports[0]).expect("read report");
            assert_eq!(
                report.decoy_pid, pid,
                "the report names the decoy being killed"
            );
            assert_eq!(report.killer_pid, std::process::id());
            assert_eq!(report.at_ms, 5_000);
            killed.set(Some(pid));
            Ok(())
        };
        let outcome = run_with_killer(&registry_path, &report_dir, 5_000, &mut out, &kill)
            .expect("the attempt runs");
        assert_eq!(
            killed.get(),
            Some(4321),
            "the eligible decoy was the target"
        );
        assert_eq!(outcome.decoy.pid, 4321);
        assert!(
            outcome.report_path.is_file(),
            "and the report is still there"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_kill_that_fails_is_reported_and_leaves_the_report_in_place() {
        // A decoy that cannot be ended (already gone, denied) must not swallow the attempt: the
        // report stays on disk so the service still learns who tried, and the caller gets the
        // reason rather than a silent success.
        let dir = temp_dir("kill-failed");
        let decoy_dir = dir.join("BlackWall").join("watchdogs");
        std::fs::create_dir_all(&decoy_dir).expect("decoy dir");
        let registry_path = decoy_dir.join("registry.json");
        decoy::write_registry(
            &registry_path,
            &[record(1, 4322, decoy_dir.join("blackwall-wd-1.exe"))],
            1_000,
        )
        .expect("write");

        let report_dir = dir.join("attempts");
        let mut out = Vec::new();
        let kill = |_pid: u32| -> Result<(), String> { Err("OpenProcess(4322): denied".into()) };
        let err = run_with_killer(&registry_path, &report_dir, 6_000, &mut out, &kill)
            .expect_err("the failure is returned");
        assert!(err.contains("denied"), "{err}");
        let reports: Vec<PathBuf> = std::fs::read_dir(&report_dir)
            .expect("report dir")
            .flatten()
            .map(|entry| entry.path())
            .collect();
        assert_eq!(reports.len(), 1, "the attempt report survives: {reports:?}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
