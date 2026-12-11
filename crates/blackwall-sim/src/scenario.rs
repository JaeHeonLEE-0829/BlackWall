//! Harmless "ransomware-like" behaviour used to exercise the BlackWall pipeline.
//!
//! The scenario is fully deterministic and confined to the guarded `--target-dir`:
//!
//! 1. a fixed AES-256 key is expanded into a real 240-byte round-key schedule that is
//!    parked on the heap (`PAGE_READWRITE` private memory) and kept alive for the whole
//!    run, so `blackwall-svc` can recover it from the frozen process dump,
//! 2. a throwaway connection to a closed local port is attempted (a stand-in for a C2
//!    beacon; nothing leaves the machine and no data is sent),
//! 3. decoy canary files inside the sandbox are overwritten with high-entropy bytes and
//!    a `.locked` twin is created — the +100 [`Signal::CanaryModify`] signal,
//! 4. the process then keeps burning CPU in a tight loop until it is either suspended
//!    by the service (`NtSuspendProcess`) or its deadline expires, which makes
//!    "suspended vs. still running" externally observable through CPU time.
//!
//! Nothing here encrypts, deletes or exfiltrates anything, and no file outside
//! `--target-dir` is touched.

use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use blackwall_core::canary::{default_set, CanaryKind, CanaryPosition, CanarySpec};
use blackwall_core::key_scanner::{expand_key_with, AesVariant};

/// Dummy AES-256 key that the simulator plants in RAM. The exact value is public: it is
/// only ever used as a test fixture, and the smoke test asserts that this value comes
/// back out of `key_candidates.json`.
pub const SIM_AES256_KEY: [u8; 32] = [
    0x42, 0x6c, 0x61, 0x63, 0x6b, 0x57, 0x61, 0x6c, 0x6c, 0x53, 0x69, 0x6d, 0x4b, 0x65, 0x79, 0x32,
    0x36, 0x30, 0x2d, 0x64, 0x65, 0x74, 0x65, 0x72, 0x6d, 0x69, 0x6e, 0x69, 0x73, 0x74, 0x69, 0x63,
];

/// Marker bytes in front of the planted schedule (`BWKEY`), useful when triaging dumps.
pub const KEY_BUFFER_MAGIC: [u8; 5] = *b"BWKEY";
/// Heap allocation size that holds the planted key schedule.
pub const KEY_BUFFER_BYTES: usize = 4096;
/// Offset of the schedule inside that allocation.
pub const KEY_BUFFER_SCHEDULE_OFFSET: usize = 64;
/// High-entropy payload written over each decoy file.
///
/// Deliberately larger than the 8 KiB decoys (and the file is truncated first), so the
/// overwrite *grows* the file: a size change is what `ReadDirectoryChangesW` reports
/// promptly, whereas a same-size rewrite only updates the last-write timestamp, which
/// NTFS defers until the handle is closed (KH-011).
pub const PAYLOAD_BYTES: usize = 12 * 1024;
/// Name of the scenario description file written into the sandbox.
pub const SCENARIO_FILE: &str = "blackwall_sim_scenario.json";

/// Description of what the simulator planted, written next to the decoys for the CI
/// harness (and for a human triaging a failed run).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScenarioReport {
    /// Fixed schema version.
    pub schema_version: u32,
    /// AES variant planted in memory.
    pub key_variant: String,
    /// Raw key as lower-case hex: the value the dumper must recover.
    pub expected_aes256_key_hex: String,
    /// Length of the expanded schedule in bytes.
    pub schedule_len: usize,
    /// Byte offset of the schedule inside its heap allocation.
    pub schedule_offset: usize,
    /// Size of the heap allocation holding the schedule.
    pub buffer_bytes: usize,
    /// Decoy files the simulator intends to modify.
    pub canary_targets: Vec<String>,
    /// Local port the throwaway connection targeted.
    pub socket_test_port: u16,
    /// Seed of the payload generator, so the write pattern is reproducible.
    pub payload_seed: u64,
    /// Process ID of the simulator (filled in at runtime).
    pub pid: u32,
}

/// A live planted key schedule.
///
/// The buffer is a `Vec<u8>` on the heap: a committed, private, read/write page the
/// service's `VirtualQueryEx` + `ReadProcessMemory` dump can capture while the process
/// is suspended.
pub struct PlantedKey {
    buffer: Box<[u8]>,
    schedule_len: usize,
}

impl PlantedKey {
    /// Expands [`SIM_AES256_KEY`] and stores the schedule in a fresh heap allocation.
    pub fn plant() -> Self {
        let schedule = expand_key_with(&SIM_AES256_KEY, AesVariant::Aes256);
        let mut buffer = vec![0u8; KEY_BUFFER_BYTES];
        let start = KEY_BUFFER_SCHEDULE_OFFSET;
        buffer[start..start + KEY_BUFFER_MAGIC.len()].copy_from_slice(&KEY_BUFFER_MAGIC);
        let schedule_start = start + KEY_BUFFER_MAGIC.len();
        buffer[schedule_start..schedule_start + schedule.len()].copy_from_slice(&schedule);
        Self {
            buffer: buffer.into_boxed_slice(),
            schedule_len: schedule.len(),
        }
    }

    /// Length of the expanded schedule that is sitting in memory.
    pub fn schedule_len(&self) -> usize {
        self.schedule_len
    }

    /// Keeps the allocation observably alive and returns the schedule bytes.
    ///
    /// `black_box` stops the optimiser from removing the allocation in release builds,
    /// which would make the dump legitimately empty.
    pub fn touch(&self) -> Option<&[u8]> {
        let slice = std::hint::black_box(&*self.buffer);
        let start = KEY_BUFFER_SCHEDULE_OFFSET + KEY_BUFFER_MAGIC.len();
        slice.get(start..self.schedule_len + start)
    }

    /// Raw slice of the whole allocation (test helper).
    pub fn buffer(&self) -> &[u8] {
        &self.buffer
    }
}

/// Lower-case hex helper (no external dependency needed for 32 bytes).
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Builds the scenario report for this process.
pub fn report(canary_targets: Vec<String>, socket_test_port: u16) -> ScenarioReport {
    ScenarioReport {
        schema_version: 1,
        key_variant: AesVariant::Aes256.name().to_string(),
        expected_aes256_key_hex: to_hex(&SIM_AES256_KEY),
        schedule_len: AesVariant::Aes256.schedule_len(),
        schedule_offset: KEY_BUFFER_SCHEDULE_OFFSET + KEY_BUFFER_MAGIC.len(),
        buffer_bytes: KEY_BUFFER_BYTES,
        canary_targets,
        socket_test_port,
        payload_seed: 0x5DEE_CE66_D1CE_1234,
        pid: std::process::id(),
    }
}

/// Writes the scenario description into the sandbox next to the decoys.
pub fn write_report(dir: &Path, report: &ScenarioReport) -> std::io::Result<PathBuf> {
    let path = dir.join(SCENARIO_FILE);
    let json = serde_json::to_vec_pretty(report)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    std::fs::write(&path, json)?;
    Ok(path)
}

/// Canary files in `dir` that already exist (deployed by the service), with the
/// documented default set as a fallback.
pub fn canary_targets(dir: &Path) -> Vec<CanarySpec> {
    let mut found: Vec<CanarySpec> = default_set()
        .into_iter()
        .filter(|spec| dir.join(spec.file_name()).is_file())
        .collect();

    if found.is_empty() {
        // Nothing deployed yet: target the two alphabetical extremes anyway.
        found = vec![
            CanarySpec::new(CanaryPosition::Top, 1, CanaryKind::Docx),
            CanarySpec::new(CanaryPosition::Bottom, 3, CanaryKind::Pdf),
        ];
    }
    found
}

/// Makes sure the decoy exists before it is overwritten (idempotent).
fn ensure_canary(dir: &Path, spec: CanarySpec) -> std::io::Result<PathBuf> {
    let path = dir.join(spec.file_name());
    if !path.is_file() {
        let content = blackwall_core::canary::generate_content(spec);
        std::fs::write(&path, content)?;
    }
    Ok(path)
}

/// Deterministic pseudo-random payload (high entropy, no external RNG).
pub fn payload(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Result of the "attack" phase.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttackReport {
    /// Decoy files that were overwritten.
    pub modified: Vec<String>,
    /// Extra `.locked` twin the simulator created.
    pub locked_copy: Option<String>,
    /// Decoy the simulator renamed to `.enc`.
    pub renamed: Option<String>,
    /// Payload writes that succeeded.
    pub writes: u32,
    /// Socket error text (empty when the connection unexpectedly succeeded).
    pub socket_result: String,
}

/// Overwrites the decoy files a few times, then leaves their last write in place.
///
/// The file handle is deliberately kept open between writes so a same-machine PID
/// correlator (Restart Manager / handle inspection) can attribute the write.
pub fn run_attack(
    dir: &Path,
    specs: &[CanarySpec],
    rewrites: u32,
    pause: Duration,
    keep_open: &mut Vec<File>,
) -> std::io::Result<AttackReport> {
    let mut report = AttackReport::default();

    let socket = SocketAddr::from(([127, 0, 0, 1], 9));
    report.socket_result = match TcpStream::connect_timeout(&socket, Duration::from_millis(250)) {
        Ok(_) => "connected (unexpected: port 9 answered)".to_string(),
        Err(err) => err.to_string(),
    };

    let mut handles: Vec<(PathBuf, File)> = Vec::new();
    for (index, spec) in specs.iter().enumerate() {
        let path = ensure_canary(dir, *spec)?;
        // Truncate first: 0 -> PAYLOAD_BYTES is a size change, which is reported at once.
        let mut file = OpenOptions::new().write(true).truncate(true).open(&path)?;
        let body = payload(0x5DEE_CE66_D1CE_1234 ^ index as u64, PAYLOAD_BYTES);
        file.write_all(&body)?;
        file.flush()?;
        report.writes += 1;
        report.modified.push(path.display().to_string());
        handles.push((path, file));
    }

    // Extension change: a brand-new `.locked` file is a prompt create notification, and
    // the overwritten decoy is still open, which is what the PID correlator needs.
    for (index, (path, _file)) in handles.iter().enumerate() {
        let locked = PathBuf::from(format!("{}.locked", path.display()));
        let body = payload(0x1CEB_00C0_FFEE_1234 ^ index as u64, PAYLOAD_BYTES);
        std::fs::write(&locked, &body)?;
        report.writes += 1;
        report.locked_copy = Some(locked.display().to_string());
    }

    // Rename the last decoy in place: renames are always reported, and the simulator keeps
    // a handle on the renamed file, so the event can be attributed to this process.
    if let Some((path, _file)) = handles.last() {
        let renamed = PathBuf::from(format!("{}.enc", path.display()));
        if std::fs::rename(path, &renamed).is_ok() {
            report.renamed = Some(renamed.display().to_string());
        }
    }

    for round in 0..rewrites.max(1) {
        for (index, (_path, file)) in handles.iter_mut().enumerate() {
            if std::hint::black_box(round) == u32::MAX {
                continue;
            }
            let body = payload(
                0x5DEE_CE66_D1CE_1234 ^ (index as u64) << 8 ^ u64::from(round),
                PAYLOAD_BYTES,
            );
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&body)?;
            file.flush()?;
            report.writes += 1;
        }
        std::thread::sleep(pause);
    }

    // Hand the open handles back to the caller: keeping them open for the rest of the run
    // is what lets Restart Manager attribute the write at any moment.
    for (_path, file) in handles {
        keep_open.push(file);
    }

    Ok(report)
}

/// Spins until `deadline`, keeping the key schedule reachable.
///
/// Returns `true` when the deadline passed (i.e. the process was never suspended).
pub fn spin_until(
    deadline: Instant,
    planted: &PlantedKey,
    heartbeat: Option<Duration>,
    keep_open: &[File],
) -> bool {
    let mut next_beat = Instant::now() + heartbeat.unwrap_or(Duration::from_millis(500));
    let mut rounds: u64 = 0;
    while Instant::now() < deadline {
        rounds = rounds.wrapping_add(1);
        // Keep the decoy handles open (and un-optimised away): Restart Manager needs them.
        std::hint::black_box(keep_open.len());
        if let Some(schedule) = planted.touch() {
            std::hint::black_box(schedule.as_ptr());
        }
        if heartbeat.is_some() && Instant::now() >= next_beat {
            println!("[sim] heartbeat rounds={rounds} still running");
            use std::io::Write as _;
            let _ = std::io::stdout().flush();
            next_beat = Instant::now() + heartbeat.unwrap_or(Duration::from_millis(500));
        }
        std::hint::black_box(rounds);
    }
    true
}

/// Spins on the CPU until `deadline`, without any file or key work.
///
/// The watchdog scenario uses it: a process that keeps burning CPU is what lets the smoke
/// script prove "suspended" with a CPU-time delta (KH-012, KH-020).
pub fn spin_wait(deadline: Instant) {
    let mut rounds: u64 = 0;
    while Instant::now() < deadline {
        rounds = rounds.wrapping_add(1);
        std::hint::black_box(rounds);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_core::key_scanner::find_schedules;

    #[test]
    fn planted_key_is_recoverable_from_its_own_memory_image() {
        let planted = PlantedKey::plant();
        let buffer = planted.buffer();
        let hits = find_schedules(buffer);
        assert_eq!(hits.len(), 1, "exactly one schedule expected");
        assert_eq!(hits[0].variant, AesVariant::Aes256);
        assert_eq!(hits[0].key_hex(), to_hex(&SIM_AES256_KEY));
        assert_eq!(planted.schedule_len(), AesVariant::Aes256.schedule_len());
    }

    #[test]
    fn planted_key_reports_the_documented_hex() {
        assert_eq!(to_hex(&SIM_AES256_KEY).len(), 64);
        assert!(to_hex(&SIM_AES256_KEY)
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn payload_is_deterministic_and_high_entropy() {
        let first = payload(7, PAYLOAD_BYTES);
        let second = payload(7, PAYLOAD_BYTES);
        let other = payload(8, PAYLOAD_BYTES);
        assert_eq!(first, second);
        assert_ne!(first, other);
        assert_eq!(first.len(), PAYLOAD_BYTES);
        assert!(blackwall_core::entropy::shannon_entropy(&first) > 6.5);
    }

    #[test]
    fn attack_only_touches_the_sandbox_decoys_and_keeps_handles() {
        let dir = std::env::temp_dir().join(format!(
            "bw_sim_attack_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let specs = default_set();
        let mut keep_open = Vec::new();
        let report = run_attack(
            &dir,
            &specs[..1],
            1,
            Duration::from_millis(0),
            &mut keep_open,
        )
        .expect("attack");

        assert_eq!(report.modified.len(), 1);
        assert!(report.locked_copy.is_some());
        assert!(report.renamed.is_some());
        assert!(report.writes >= 3);
        assert_eq!(keep_open.len(), 1, "handle must stay open for attribution");

        let renamed = report.renamed.expect("renamed path");
        let bytes = std::fs::read(&renamed).expect("encrypted twin");
        assert_eq!(bytes.len(), PAYLOAD_BYTES);
        assert!(blackwall_core::entropy::shannon_entropy(&bytes) > 6.5);

        let mut files: Vec<String> = std::fs::read_dir(&dir)
            .expect("read_dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect();
        files.sort();
        assert_eq!(
            files.len(),
            2,
            "sandbox must contain only the encrypted decoy and its twin: {files:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn canary_targets_falls_back_to_the_documented_pair() {
        let dir = std::env::temp_dir().join(format!(
            "bw_sim_targets_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let specs = canary_targets(&dir);
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].file_name(), "!00_bw_canary_01.docx");
        assert_eq!(specs[1].file_name(), "zzz_bw_canary_03.pdf");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn report_round_trips_through_json() {
        let report = report(vec!["!00_bw_canary_01.docx".to_string()], 9);
        let json = serde_json::to_string(&report).expect("json");
        let parsed: ScenarioReport = serde_json::from_str(&json).expect("parse");
        assert_eq!(parsed, report);
        assert_eq!(parsed.expected_aes256_key_hex, to_hex(&SIM_AES256_KEY));
    }
}
